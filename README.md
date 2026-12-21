# Cede

Let your agents work without giving up your computer.

Cede is an early Rust prototype for running background work on a personal machine.
Its first job is to tell you whether a command ran. A test program can exit 75.
An admission check can also return 75 without starting the tests. A fresh client
should be able to tell those apart, even after the terminal and systemd scope are gone.

**Current scope:** foreground commands on Linux in an **existing**, memory-bounded
cgroup v2. Cede observes that boundary; it does not create the limit, reserve RAM
or protect unrelated SSH sessions yet. No daemon, queue, installer or remote control.
The inspection command reads saved receipts, including on macOS.

## Try it

Build with recent stable Rust. The example uses a systemd user session on Linux.
Use a disposable shell, not a production workload.

```sh
cargo build --locked
systemd-run --user --scope --quiet --collect -p MemoryMax=128M -p MemorySwapMax=0 \
  -- ./target/debug/cede run --need-mib 1 -- sh -c 'echo ran; exit 75'
```

Copy the ID printed to stderr after `cede: receipt`. In a new terminal on the
same host with the same state directory:

```sh
./target/debug/cede inspect <id>
./target/debug/cede inspect <id> --json
```

Repeat the launch with `--need-mib 129`. The scope cannot accommodate the request.
The command prints no `ran`, exits 75 and leaves a different receipt. Compare
`outcome.kind`: `exited` with `code: 75` versus `deferred` with `reason: memory`.
Deferred means **not queued**. The request is an estimate, not a new limit.

By default the last 256 attempts live in `$XDG_STATE_HOME/cede` or
`~/.local/state/cede` (unresolved attempts are protected). Keep state on a
private local filesystem. [Security and recovery](SECURITY.md).

## Development

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo build --locked
shellcheck tests/linux.sh
bash tests/linux.sh
```

The last check needs Linux, Bash, jq and a real systemd user manager. It uses
temporary state and short-lived scopes, including a deliberate interruption of a
test supervisor. Set `CEDE_TEST_SLICE` to an existing user slice to keep the checks
inside a managed pool and exercise a finite parent limit.

[Vision](VISION.md) · [Design](DESIGN.md) · [Architecture](ARCHITECTURE.md) ·
[Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0](LICENSE)

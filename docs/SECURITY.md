# Security, trust, and recovery

Use Cede as an ordinary user on a trusted machine. It does not isolate untrusted
code. Keep the state directory on a private local filesystem. Anyone with your
account can alter receipts or bypass the launcher. A receipt ID grants no access.

## In-scope threats and boundaries

- Receipt integrity and redaction. Receipts contain the host, numeric user ID,
  times, memory readings, cgroup paths, and outcome. Cgroup paths can reveal
  account names and systemd unit names. Do not put sensitive information in those
  names. Cede does not copy command arguments, output, or environment variables
  into the receipt. When `--limit-mib` creates a new systemd scope, command
  arguments pass to the launch helper over a private Unix socket instead of the
  `systemd-run` command line. Shell history, process listings, and other
  supervisors may still record arguments, so keep secrets out of commands and
  review receipts before sharing them. To count running libvirt virtual
  machines on Linux, Cede reads only the `-m` size from a QEMU process's
  command line under `/machine.slice` and never stores or prints any other part
  of that command line. Cede never uses `sudo` and never pauses, stops, or
  starts virtual machines.
- Service access and authorization. Use `cede serve` only with trusted clients
  in the same account. Launch requests over the private Unix socket require a
  matching peer user ID, and the client's cgroup and start time must match what
  the kernel reports. Read-only `status` and `inspect` queries require a
  matching peer user ID. `cede serve` writes a mode `0600` authorization token
  to `owner.token` inside the mode `0700` state directory. `cede cancel`
  requires both a matching peer user ID and that token, verified in constant
  time. A receipt ID alone grants no control access. `cede pause` and
  `cede resume` write or remove `paused.json` inside the mode `0700` state
  directory using the existing same-user directory checks and no separate
  token. Any job or command running as this user may pause or resume new
  launches.
- Safe failure and PID reuse. On Linux, the service opens a `pidfd` and records
  `/proc/<pid>/stat` start time at launch so stale cancellation requests cannot
  signal a reused process ID. Cancellation reports `cancel_pending` until the
  host confirms exit.
- Command environment. With `--service`, the command gets the client's
  environment, including its search path and any credentials in it. Cede passes
  that environment in memory and does not save it. Like any process environment,
  other processes in your account can read it while the request waits or runs.
- Memory-limit enforcement. Cede refuses to start a command when it cannot
  verify a finite `memory.max` hard limit or preserved ancestor ceilings. That
  covers the finite memory limits on the client's own cgroups, not its CPU, I/O,
  process count or swap limits. With `--limit-mib`, Cede also verifies zero
  `memory.swap.max` when swap is present.
  Without `--limit-mib`, Cede requires a finite `memory.max` hard limit and does
  not check `memory.swap.max`. Cede never falls back to an unrestricted launch.
- Kernel OOM kill order. Before running a command, Cede raises
  `/proc/self/oom_score_adj` to `1000` in the launch helper that becomes the
  command, for both service jobs and direct `cede run`. Child processes inherit
  `1000`, while the caller, `cede serve`, and `cede __guard` keep their own
  scores. Cede never lowers a score, and a failed write logs one warning and
  still starts the command. `systemd-oomd` ignores `oom_score_adj` and selects
  eligible descendant cgroups by swap usage above 5% for swap limits or by
  reclaim activity for memory pressure, so Cede can influence only kernel OOM
  kills on its own.
- Supply chain and code safety. `Cargo.toml` forbids `unsafe` code, CI runs
  `gitleaks`, `cargo deny`, and `cargo machete`, and `scripts/check` runs copy
  checks and policy tests.

## Out of scope

- Untrusted code isolation or sandboxing. Cede is a local memory governor, not a
  container runtime or VM boundary.
- A compromised local OS user account with direct access to the state directory,
  `owner.token`, or receipts.
- Separate users, different state directories, or child processes that outlive
  Cede consuming memory outside the checked cgroup tree.
- Memory enforcement on macOS and Windows. Only offline receipt reading and
  scanning work on those systems.

## Recovery

If Cede stops before it collects an exit status, check whether the command is
still running. If unresolved attempts fill the store, stop new launches.
Investigate each attempt before moving its receipt out of the state directory.

Close `cede serve` only after checking for unfinished work. If the service
stops unexpectedly, check what the command changed before starting another one.

## Reporting

Report sensitive issues privately to the repository owner. Omit tokens,
command lines, and details about other processes.

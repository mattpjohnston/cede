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
  of that command line. Cede never uses `sudo`, and never pauses, stops, or
  starts these virtual machines. A job started with `--vm` is different: the memory
  guard may pause it. Any program that can submit a job can use `--vm` to keep that job
  from being stopped by the guard. Limits and `cede cancel` still apply to it.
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
- Sandboxes and containers. With `--service`, a command runs beside the service, not
  inside the client, so it could leave the client's sandbox. The service refuses a
  client that has another namespace or root directory, more seccomp filters, or
  `no_new_privs` when the service has none. It also refuses a client that it cannot
  check, such as one in a shell that `newgrp` started. This is no isolation. If you
  give the service `no_new_privs` or a seccomp filter of its own, it can miss a client
  that Landlock or another filter restricts. A sandbox that can reach your systemd user
  bus can start programs outside it without Cede.
- Safe failure and PID reuse. On Linux, the service opens a `pidfd` and records
  `/proc/<pid>/stat` start time at launch so stale cancellation requests cannot
  signal a reused process ID. Cancellation reports `cancel_pending` until the
  host confirms exit.
- Command environment. With `--service`, the command gets the client's
  environment, including its search path and any credentials in it. Cede passes
  that environment in memory and does not save it. Like any process environment,
  other processes in your account can read it while the request waits or runs.
  The command gets the client's umask too, so its files are as private as they
  would be without Cede.
- Kept output. `cede run --service --keep-output` saves what a command prints, which
  can include secrets. It is off by default. The file has mode `0600` or `0400` inside the mode
  `0700` state directory, and other processes in your account can read it. Cede deletes
  it together with the job's receipt and never copies it into the receipt.
- Job keys. With `--key`, the receipt holds the key and a SHA-256 of the working
  directory and the command. The hash does not show the command, but someone who has
  the receipt can check a guess. Do not share such a receipt if the command held a
  short or common password. A `--label` is saved as written. Cede never puts an
  argument in one. A link to `cede` uses its own name and words from a fixed list.
- Links. A link to `cede`, such as `cargo`, runs the real program itself instead of a job
  if the caller has `no_new_privs` or a memory limit that a job would leave. So an agent
  in a sandbox stays in it. If the service refuses the caller because of another kind of
  sandbox, the link starts nothing. It finds the real program in the caller's own `PATH`,
  as the caller's shell would.
- Memory-limit enforcement. Cede refuses to start a command when it cannot
  verify a finite `memory.max` hard limit or preserved ancestor ceilings. That
  covers the finite memory limits on the client's own cgroups, not its CPU, I/O,
  process count or swap limits. With `--limit-mib`, Cede also verifies zero
  `memory.swap.max` when swap is present.
  Service jobs also require verified RAM and swap limits on the work group.
  A direct run without `--limit-mib` requires a finite `memory.max` hard limit.
  Cede never falls back to an unrestricted launch.
- Kernel OOM kill order. Before starting a command, Cede raises
  `/proc/self/oom_score_adj` to `1000` without lowering a score. Scope helpers
  set their own before `exec`, so `cede serve` and `cede __guard` keep theirs.
  Direct `cede run` without `--limit-mib` raises its score for `spawn` and
  restores it straight after. A failure warns once and still starts the
  command. `systemd-oomd` ignores `oom_score_adj`, so this steers only the
  kernel OOM killer.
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

If the service stops while a job runs, `cede inspect <id>` shows how the job ended,
or says that the result was lost. A lost result means you must check the command's
work yourself. The job's own process records its exit in the state directory, so a
command that runs as you can change that record, as it can change a receipt. If unresolved attempts fill the store, stop new launches.
Investigate each attempt before moving its receipt out of the state directory.

Close `cede serve` only after checking for unfinished work. If the service
stops unexpectedly, check what the command changed before starting another one.

## Reporting

Report sensitive issues privately to the repository owner. Omit tokens,
command lines, and details about other processes.

# Cede

Let your agents work without giving up your computer.

Cede checks whether a command fits in an existing Linux memory budget.
It saves a receipt you can read in another terminal. If the launcher stops
before it records the exit, Cede reports the result as unknown.

A test program can exit 75. Cede can also return 75 without starting the tests.
The receipt tells you which happened.

This prototype admits direct commands one at a time per state directory, or
reserves memory atomically and queues bounded waits across concurrent requests
through `cede serve`. It either checks an existing memory limit in the current
cgroup v2 hierarchy or creates and verifies a new systemd user scope with
`--limit-mib`. Running commands and `cede serve` require Linux with cgroup v2.
On macOS and Windows, `doctor`, `status`, `inspect`, and `explain` read and
scan saved receipts offline without starting commands.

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

Copy the ID printed to stderr after `cede: receipt`, or discover recent saved
receipts from a fresh terminal with `cede status --recent`:

```sh
./target/debug/cede doctor
./target/debug/cede status
./target/debug/cede status --recent 5
./target/debug/cede inspect <id>
./target/debug/cede explain <id>
./target/debug/cede wait <id>
./target/debug/cede output <id>
./target/debug/cede cancel <id>
./target/debug/cede pause
./target/debug/cede resume
```

You can shorten `<id>` to its first 8 or more characters. If several jobs match,
Cede lists them and stops.

Add `--json` to any of those commands except `cede output` for machine-readable output. When a
command with `--json` fails with an error before producing its report (for
example a missing or invalid receipt, a bad state directory, or an unreachable
service on `cancel`), Cede writes `{"ok":false,"error":"..."}` to stdout
alongside the stderr message and exits `1`. On Linux, `cede doctor --json`
still prints its ordinary report with no stderr error when a host check fails
and exits `1`. `cede pause`
stops new launches while running and starting workloads carry on, and
`cede resume` allows them again. Both report `service_state` and say when
`cede serve` is stopped or unreachable. `status`, `explain`, `cancel`, and `doctor` report the host, actor user ID,
observation time, staleness flag, enforced limits, and permitted actions. Live
`status` and `doctor` report `guard.lock_detail` when the memory guard runs
without locked memory. Live `status` also reports `running_jobs` and
`max_running`. `inspect` includes the same live metadata under `view` for saved
schema 3 receipts and active workloads. Live adopted workloads carry
`adopted: true` on `status`, `explain`, `cancel`, and under `view` on
`inspect`. Cede supports only receipt schema 3 and treats only canonical
lowercase hyphenated `<uuid>.json` regular files as receipts. On Linux, Cede
never follows symlinks or blocks on non-regular receipt entries. On macOS and
Windows, offline reads check that the path is a regular file before opening,
without `O_NOFOLLOW` or `O_NONBLOCK`. When Cede finds an older, damaged, or
non-regular receipt entry, it reports the file without modifying or deleting
it, `status` and `inspect` still show other valid receipts, and new runs still
start while the store has room. `explain`
also reports check-time `headroom_bytes`, `reserved_bytes`,
`reserved_used_bytes` when running jobs already use part of that, and
`sampled_at_unix_ms`, and labels historical check-time limits separately from
live enforced limits in text. Non-started workloads report state `deferred`,
`cancelled`, or `launch_failed`, never `completed`. Queued requests report
state `queued` with their wait reason, queue position, deadline, and cancel
permissions while waiting.

`status` lists active or unresolved workloads under `workloads`. It always
includes live service workloads and adds up to 256 newest unresolved saved
receipts within the 2 MiB service reply limit. When Cede shortens the list,
`status` says how many unresolved receipts it left out and sets
`omitted_unresolved_receipts` in JSON. The scan caps retained file data at
4 MiB for unresolved receipts and 4 MiB for recent resolved receipts. On Linux,
`status` also prints a read-only host memory summary after Cede's workloads and
includes raw byte counts under `host_memory` in `status --json`. The reserve in
it is what the next service job must leave free, or 15% of RAM when no service
answers. That pass shows Cede service jobs, notes that direct runs are counted in the group they run in, lists
running libvirt virtual machines under `/machine.slice` with their full size,
use so far, and held-back memory, rolls other
groups up by service or scope, and reports files in memory, swap, and
unaccounted memory. It stops after 200 ms if a read is slow, reports any
virtual machine it cannot count instead of treating it as zero, and uses `null`
for any total with an unreadable or missing part. Offline `status` on macOS and
Windows omits `host_memory`. Add
`--recent [N]` (default `10`) to include up to `N` recent saved deferred,
failed, or completed receipts under `recent`. When `owner.sock` does not exist
on Linux, `status` reports `service_state: "stopped"` and `stale: true`. When
`owner.sock` exists on Linux but refuses connections, times out, or fails to
answer, `status` degrades to `service_state: "unreachable"`, `stale: true`, a
fresh observation timestamp, and offline unresolved receipts rather than
exiting with an error. `doctor` reports host readiness and unresolved receipt
IDs.

## Exit codes

- `0`: The command succeeded, `cede serve` stopped cleanly on `SIGTERM`, or
  `status`, `inspect`, `explain`, `cancel`, `pause`, `resume`, or a ready
  `doctor` check succeeded. `status` and `doctor` still exit `0` when some
  saved receipts fail validation, reporting `receipt_scan_ok: false` and
  `receipt_scan_error` (on Linux, `doctor` still exits `1` when the memory
  controller is not ready).
- `1`: Cede refused the operation or encountered an error, including a missing
  cgroup limit or controller on `run`, a failed command launch, an unreachable
  service on `run --service` or `cancel`, a protocol version mismatch with the
  service, a full wait queue of 64 waiting requests, a queued workload
  cancelled before launch, a queued workload aborted because `cede serve`
  stopped or could not recheck host capacity (saved with `outcome.kind` set to
  `"deferred"` and `reason` set to `"aborted"`), a state directory error on
  `pause` or `resume`, a
  missing or invalid receipt on `inspect`, `explain` or `wait`, a lost result on
  `wait`, a short ID that matches no job or several, or `doctor` when the
  Linux memory controller is not ready. For `cede serve`, exit `1` covers
  failures that a restart may fix: an active direct `cede run`, a missing
  memory controller, a work group whose limits Cede cannot set and check, a
  saved job that Cede cannot check, a failure to set up files, sockets, signals or threads, or a fatal
  error while running.
- `2`: Invalid CLI arguments, such as `--need-mib 0`, `--limit-mib 0`,
  `--max-running` outside `1` to `64`, `--wait` with a nonzero duration without
  `--service`, `--stop-on-disconnect`, `--keep-output`, `--key`, `--label` or `--vm` without
  `--service`, `--key` with `--stop-on-disconnect`, `--recent 0`, or a malformed ID
  or one shorter than 8 characters.
- `75`: Admission was deferred for `memory`, `busy`, `queue`, or `timeout` with
  nothing started, or the started command itself exited 75. In the second case,
  the last line on stderr says so. Owner pause, memory
  guard pauses, memory pressure, host disk pressure, and low free disk
  space also defer with reason `busy` and record the hold details in the
  optional `hold` field. This happens immediately, when a `--wait` deadline
  expires, or when a tightened limit makes a queued request unable to fit even
  when idle. Check `outcome.kind` in the receipt to tell which happened.
- `78`: `cede serve` refused to start for a reason that a restart cannot fix,
  matching systemd `RestartPreventExitStatus=78`. This covers missing
  `XDG_STATE_HOME` and home directory, running `cede serve` outside Linux, bad
  state directory ownership or mode other than `0700`, a lock file that Cede may
  not open, another `cede serve` holding `owner.lock`, a non-socket at
  `owner.sock`, a socket path over the Linux Unix socket limit, and an open file
  descriptor limit too low to run the service.
- `124`: The `--timeout` of `cede wait` ran out before Cede saw the job end. Cede
  left the job alone. A command can also exit 124 itself, and stderr tells which
  happened.
- `126` or `127`: A link to `cede` could not start the real program, or found none in
  `PATH`. A program that cannot start as a job gives `1`, as with `cede run`.
- `130`: Ctrl-C ended `run --service` before the service gave a final answer.
  The job may still run, unless Cede says that nothing started. If an answer
  arrives first, its own code applies, such as `1` for a job that Ctrl-C removed
  from the queue. Ctrl-C during `cede wait` ends only the waiting.
- `130` or `143` with `--stop-on-disconnect`: Ctrl-C or `SIGTERM` ended the job, or
  Cede says that nothing started. If Cede says that the job may still run, or if you
  sent another signal a second or more after the first, the client left before the job
  had ended.
- Child exit code (`0` to `255`) or `128 + signal`: The command started and
  finished with that status or signal. `cede wait` exits with the same code as
  `cede run`. Retry with a higher `--limit-mib` only when `termination.cause` is `job_limit`.

For a finished job in its own scope, the receipt may include
`termination.cause`, `guard.stopped`, or `stopped_on_disconnect`. Each field
records what Cede observed and does not prove every detail of how the command
ended:

- `termination.cause` set to `job_limit`: The kernel killed a process in this
  job after the job's own memory limit ran out.
- `termination.cause` set to `shared_limit`: The kernel killed a process in
  this job after a shared ancestor memory limit ran out.
- `termination.cause` set to `systemd_oomd`: `systemd-oomd` killed a process
  in this job.
- `termination.cause` set to `memory`: The host killed a process in this job
  for memory, and Cede could not tell which limit fired. None of these four
  memory causes proves that the main command was the killed process. A child
  process may have died for memory while the command exited 0 or another
  status.
- `termination.cause` set to `owner_cancel`: Cede accepted `cede cancel`
  before the job exited and found no memory kill. It does not prove that
  Cede's signal ended the command. The command may have exited on its own,
  caught `SIGTERM`, or died from another process's signal.
- `guard.stopped` set to `true`: The memory guard sent `SIGKILL` to the
  paused job's scope through `cgroup.kill` after the shared 3 s stop timer
  expired while the guard stayed in its low-memory state. The guard enters that
  low-memory state when `MemAvailable` drops below the 15% reserve or cannot be
  read, and leaves it only after every `MemAvailable` reading stays at or above
  the reserve for 1 s. The shared 3 s stop timer runs under two paths. On the
  high-stall path, 1 s host memory stalls are at 20% or higher, at least one
  job is paused, and no remaining non-VM job can be paused. That happens once
  every non-VM job is paused, or when freezing a remaining non-VM job fails
  after its 5 s turn if it is still working or after a late reading. On the
  full-swap path, every non-VM job is paused, swap exists with free swap at or
  below one fifth of total swap, and an eligible paused victim remains. Those
  two paths share one timer, and a recovery under 1 s does not clear the
  low-memory state. Because of that, `guard.stopped` does not prove that every
  non-VM job was paused or that a below-reserve reading occurred on the stop
  tick. It also does not prove 3 s of 20% memory stalls on its own, or that no
  other signal or exit raced with `cgroup.kill`. Cede leaves `termination`
  absent for a guard stop so older builds still read the receipt.
- `stopped_on_disconnect` set to `true`: For a started job, Cede began to
  stop it before it exited, because a `--stop-on-disconnect` client
  disconnected. That client may belong to this job or to any job above it in
  a nested chain. Cede found no memory kill, owner cancel, or guard stop. It does not prove
  that a signal from Cede ended the command. For a queued or unstarted job,
  Cede removed or stopped the request before launch for the same reason.

For a finished job in its own scope, the receipt also records optional `peak`
(`memory_bytes` and, when the kernel provides it, `swap_bytes`) from cgroup v2
`memory.peak` and `memory.swap.peak`. `memory.peak` counts the highest memory
charged to that group, including private memory, file cache, shared memory, and
kernel memory. Linux can take file cache back, so `own_bytes` gives the most
memory that Cede saw the job hold without it, in RAM and swap together. It comes
from readings up to a second apart, so it can miss a short spike. `cede inspect` shows both next to
what was asked for.
Cede reads it about once a second while the job runs, and once at the end. If it
misses the last reading, or a background child outlives a direct run, it saves
`at_least: true`, and the real peak can be higher. Direct runs in an inherited
cgroup leave `peak` out, and Cede omits any value it could never read.

Repeat the launch with `--need-mib 129 --limit-mib 128`. The scope cannot
accommodate the request. Cede returns 75 without starting the command. Compare
`outcome.kind`: `exited` with `code: 75` versus `deferred` with `reason: memory`.
The receipt lists each bounded cgroup, its memory usage, and its finite limits.
It records which limit determined headroom and which limit determines idle
feasibility. It also lists the processes the boundary covers and those it
leaves outside. You can still read these values after systemd removes the
scope.

Cede keeps 15% of RAM free for your other programs. While `cede serve` has no
running job, it keeps only 5% free when it decides whether the next one fits.
Waiting would free nothing then, because no Cede job can end and give memory back.
As soon as one job is starting or running, every further job must leave the full
15% free. Your other programs have less room while a job that needed this runs.
The memory guard still watches for stalls. A direct `cede run` always keeps 15%
free. The receipt records the reserve that Cede used as `memory.reserve_bytes`.

Without `--wait` (or with `--wait 0`), deferred means **not queued**. With
`--service --wait <duration>` (for example `500ms`, `5s`, or `2m`), Cede queues
up to 64 feasible requests separately from running jobs until capacity returns,
their deadline expires, a tightened limit makes them unable to fit when idle, or
an authorised `cede cancel <id>` removes them. When 64 requests are already
waiting, Cede refuses another request that would wait with exit code 1 without
starting anything. When the PC itself lacks memory, Cede also names what holds the
most of it now, such as agent sessions, virtual machines or files in `/tmp`.
`cede serve --max-running N` sets the running bound from 1 to
64 (default 16); memory still decides first. At startup, `cede serve` raises its
soft open file descriptor limit up to the hard limit to cover its running,
nested, and waiting bounds together with any surviving jobs it must adopt.
If the hard limit is lower, it caps new concurrency bounds to fit or exits
78 if safe startup and adoption cannot fit. Early deferral from a tightened
limit records `wait.resolution: "deferred"` instead of `"expired"`. Once the
service scheduler admits a job, Cede does not refuse it if free memory dips
before launch, though it still checks the scope boundary and fixed limits. The
reservation, the host memory reserve, and the memory guard cover small drops
before launch, while direct `cede run` without `--service` still runs the late
memory check. Cede refuses requests upfront when they exceed the tightest
`memory.high` throttle, `memory.max` hard limit, or host usable memory even when
idle. `--need-mib` is an estimate. With `--limit-mib`, Cede asks systemd to
enforce a memory ceiling on a new scope. Cede refuses to run if it cannot verify
that ceiling or if the new scope would leave a bounded caller cgroup behind.

On Linux, Cede reads running libvirt virtual machines under `/machine.slice` on
every host memory check and holds back each machine's configured `-m` size
minus its `anon` and `shmem` use so far. Both `cede serve` and direct
`cede run` subtract that held-back total from free host memory without changing
`MemAvailable`, and Cede reports any virtual machine it cannot count instead of
treating it as zero. To ask Cede before starting a virtual machine, run the
start command with `cede run --service --wait DURATION --need-mib VM_SIZE -- <start-command>`.
That holds the reservation until the command finishes and Cede sees the
running virtual machine itself. While that start command is still exiting after
the virtual machine appears, Cede briefly holds both the start reservation and
the virtual machine's unclaimed memory.

Cede keeps up to 256 receipts in `$XDG_STATE_HOME/cede` or `~/.local/state/cede`.
It keeps unresolved attempts even when newer receipts arrive.
Each receipt can be at most 1 MiB.
See [Security and recovery](docs/SECURITY.md).

## Try the Linux service

Start `cede serve` in a user session. It creates a work group for jobs inside
its parent slice. The service and guard run outside the work group. Cede sets a
hard limit of total RAM minus its host reserve and lets jobs use at most four
fifths of the machine's swap. Free memory and any tighter parent limit still govern
admission. Use `cede serve --max-memory-mib N` to lower the RAM cap. If jobs from
an earlier service still use more than a lower cap, Linux may stop them.

To try a second service with its own state and work group, use a disposable slice.

```sh
slice="app-cede-try_$(tr -d '-' </proc/sys/kernel/random/uuid).slice"
systemd-run --user --scope --collect --slice="$slice" -- bash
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
that client. Run `./target/debug/cede wait <id>`. It exits 42 when the job ends,
even though the client has gone. Stop the idle service and leave the shell:

```sh
kill "$owner"
exit
```

Back in your original shell, remove the disposable slice:

```sh
jobs_slice="${slice%.slice}-cedejobs.slice"
systemctl --user stop "$jobs_slice" "$slice"
systemctl --user revert "$jobs_slice"
```

You can submit from any of your terminals or background jobs. Set the same
`XDG_STATE_HOME` there first. Each job runs inside its own scope under the work group,
with the client's environment, working directory, streams, umask, nice value and
`ulimit` limits. On many PCs `/tmp` is held in memory. There, Cede sets
`TMPDIR=/var/tmp` for a job, so that its temporary files go to disk. It does so only
if `/var/tmp` is on disk and the job may write there. If you set `TMPDIR` yourself,
Cede keeps your choice.
`cede status` and `cede doctor` show its RAM and swap limits.
With `--limit-mib`, that job scope also sets its own `MemoryMax` and
`MemorySwapMax=0`. If the client's own cgroup has a memory limit that would no
longer apply, Cede refuses the request. It also refuses a client in a sandbox or
container that the service is not in, because the job would run outside it.

Add `--stop-on-disconnect` with `--service` when a job should stop if its
client goes away. If that client closes or dies before the job ends, including
on `SIGKILL`, the service cancels the whole job with `SIGTERM`, waits the
existing 2 second grace period, and kills any remaining processes. Cede removes
a queued request from the queue so it never starts. Receipts record
`stopped_on_disconnect: true` so they stay distinct from `cede cancel`. Cede
never records a job that finishes on its own as stopped on disconnect. Without
`--stop-on-disconnect`, a client disconnect leaves the job running.

With `--stop-on-disconnect`, Ctrl-C or a `SIGTERM` to the client stops the job in
the same way, and the client stays until the job has ended. So you see its last
output and get its exit code, and `timeout 60 cede run` returns only when the
command is gone. The job gets `SIGTERM` in both cases. If the service has not said
within 10 seconds how the job ended, the client leaves and tells you so.

Ctrl-C while a job waits removes it from the queue, because it never started.
Without `--stop-on-disconnect`, a job that has started keeps running, and the
client leaves without waiting for it. After Ctrl-C the client waits a few seconds
for the service's answer. If none arrives, it says that the job may still run and
how to check.

Signals to the client that come within one second are one request, because `timeout`
and npm can send theirs twice. Another one a second or more later ends the client at
once.

`cede wait <id>` waits until a service job has ended, then exits with the code
that `cede run` uses for it. Use it from any terminal after a client has gone, or
for a job that has already ended. It follows a waiting job through the queue, and
carries on when the service stops or restarts. Ctrl-C ends only the waiting, and
so does `--timeout 10m`, which exits `124`. Neither touches the job. A line on
stderr says how the job ended, which tells a job's own exit 1, 75 or 124 from
Cede's. With `--json`, stdout has the same report as `cede inspect --json`
instead, or `"ok": false` with an error if the time ran out. If the result is
lost, `cede wait` says so and exits `1`. It cannot wait for a direct run.

Add `--keep-output` with `--service` to save what a job prints. The caller still
gets the output as usual. If the caller goes away, the job carries on and its
output is still saved, unless you also asked for `--stop-on-disconnect`. Without
`--keep-output`, a job usually ends the next time it prints after its caller has
gone.

`cede output <id>` prints the saved output to stdout, during the job or after it.
Stdout and stderr of the job are in one stream there. A line on stderr says if the
start is gone, if the end may be missing, or if Cede has not seen the job end. Pick up a job after a crash like this:

```sh
cede wait <id>
cede output <id>
```

- Cede keeps the last 7 to 8 MiB of each job. The file is private to you, and Cede
  deletes it together with the receipt.
- The command prints to a pipe, not to your terminal. Some programs then leave out
  colours or print in larger blocks.
- The order of stdout and stderr is exact only if both go to the same place, such as
  with `2>&1`.
- Output that a leftover process prints after the command has ended may be lost.

Add `--key` with `--service` to make a request safe to repeat. Choose a name for the
piece of work, such as `build-42`:

```sh
cede run --service --need-mib 4096 --keep-output --key build-42 -- cargo build
```

If a job with that key is waiting, running or over, Cede starts nothing. It waits for
that job to end, prints its saved output to stdout, and exits with its exit code. So
if an agent dies during a build, the next agent runs the same line and gets the result
of the first build.

- The command and the working directory must be the same as the first time. If not,
  Cede refuses and exits `1`. It does not compare the environment or the memory
  options, and those of the first request count.
- A request that never started gives its key back. You can repeat it, and Cede tries
  again.
- A job that failed, was killed or ran out of memory has a result, so it keeps its key.
  If the result is lost, Cede says so and exits `1`. To run the command again, use a
  new key.
- A key lasts as long as the job's receipt. Cede keeps up to 256 receipts and deletes
  the oldest finished ones first. A service older than this option drops the key of a
  job that it takes over.
- Without `--keep-output` on the first request, you get only the exit code.
- A key has 1 to 100 ASCII letters, digits or symbols, and no spaces. The receipt shows
  it, so do not put a secret in it. You cannot combine it with `--stop-on-disconnect`.

Add `--label` with `--service` to say what kind of job this is, such as `cargo-test`.
Many jobs can share a label. `status`, `inspect` and the receipt show it, so you can
see what runs and compare the memory use of jobs of one kind:

```sh
cede run --service --need-mib 2048 --label cargo-test -- cargo test
```

A label changes nothing about how a job runs. It has the same form as a key, and the
receipt shows it too, so do not put a secret in it. `cede run` never makes a label from
the command, because arguments can hold secrets.

Add `--vm` with `--service` when the command is a virtual machine:

```sh
cede run --service --need-mib 8192 --vm -- qemu-system-x86_64 -m 7680 disk.qcow2
```

If the memory guard stopped it, that would be like pulling its power plug. So when the
PC stalls, the guard pauses all other jobs first. If the PC is also short of memory, it
then stops them one at a time. If the PC still stalls 3 s after the last of these steps,
and the guard has no other job to stop, it pauses the virtual machine too. The guard
never stops a virtual machine, and resumes it before all other jobs.

- All limits still apply, and so does `cede cancel`. If memory runs out completely, Linux
  can still kill a virtual machine.
- Cede does not check that the command is a virtual machine. `status`, `inspect` and the
  receipt show the mark. Jobs that the virtual machine's program starts do not get it.
- A paused virtual machine stands still, so a program that waits for it may run into its own
  time limit. While the job runs, `guard.pause_count` and `guard.pause_total_ms` count its
  pauses, including one that is not over yet. They are in each entry of `workloads` in
  `status --json` and under `view` in `inspect --json`. Add that time to your limit.

The client and `cede serve` must be the same build for Ctrl-C to remove a
waiting job, for a client with `--stop-on-disconnect` to see its job end, and for
the last line that explains a command's own exit 75. After you replace the
binary, restart `cede serve`.

When `NOTIFY_SOCKET` is set, `cede serve` sends `READY=1` only after startup
recovery finishes and `owner.sock` accepts requests, and sends `STOPPING=1`
when stopping. On `SIGTERM`, `cede serve` stops taking requests, removes
`owner.sock`, refuses waiting requests with a plain reason and a final
`aborted` receipt, leaves running jobs alive in their own scopes, and exits
`0`. If a job is being stopped at that moment, the service finishes that first. After
10 seconds it leaves a job that still has a live process to the next service. Once
nothing is left of a job, the service always finishes saving its result. `SIGINT` keeps the default Linux signal termination. If a running job
outlives the service, its client exits `1`, reports that the outcome is
unknown, names `cede inspect <id>`, and warns not to retry automatically. With
`--key` it says instead that the same command is safe to run again.

When `cede serve` restarts on the same host and user, it adopts surviving
`cede-<id>.scope` jobs before accepting new requests, thaws any scope that was
left frozen, holds their full requested memory and run slots until each scope
empties, and accepts unfiltered `cede cancel <id>`. Adopted jobs keep running
even if they were started with `--stop-on-disconnect`, because the restart
already lost their client connection.

Each service job has a small Cede process that records how the command ended. If the
service was gone at that moment, `cede inspect <id>` still shows the exit code or
signal, along with `owner_cancel` after an accepted `cede cancel` and `job_limit`
when the job hit its own memory limit. If that process was killed too, for example
with the whole job or by a power cut, Cede says that the result is lost. It never
guesses.

If a job's scope is already empty or gone, `cede serve` holds nothing for it and starts. If `cede serve` cannot verify an
uncollected or unreadable receipt, it exits `1` without changing any receipt.

`cede serve` also runs an emergency memory guard child process. Every 100 ms it reads how
much the PC and Cede's jobs stall on memory, and how much is available. It pauses the
newest service jobs at 20% memory stall, and more of them while the stall goes on, so
the oldest job gets on with its work for as long as possible. The stall is measured over
1 s when `MemAvailable` is below the 15% host reserve or unreadable, and over 5 s when
`MemAvailable` is at or above that reserve. The last job that works is paused only when the
stall over 5 s is at 20% too, and not within 5 s of the last pause or resume. With memory
above the reserve, a stall counts only as far as the jobs feel
it too, so a program that waits at its own memory limit does not pause them. The same
goes for the memory pressure that holds new work. While jobs are paused, Cede holds new
starts until they resume and notifies waiting clients on stderr while keeping command
stdout intact. The guard enters its low-memory state when `MemAvailable` drops below
that reserve or cannot be read, and leaves it only after every reading stays at or above
the reserve for 1 s. In that low-memory state, the guard runs one shared 3 s stop timer
under two paths. On the high-stall path, the timer runs while the 1 s stall is at 20% or
more, at least one job is paused, and no remaining non-VM job can be paused. That covers
states where every non-VM job is paused and states where freezing a remaining non-VM job
fails after its 5 s turn if it is still working or after a late reading. On the
full-swap path, the timer runs only when every non-VM job is paused, swap exists with
free swap at or below a fifth of total swap, and an eligible stop victim remains. Because
both paths share that timer, high stalls followed by calm stalls with full swap keep the
timer running instead of resetting it or resuming jobs into the same shortage. When the
timer reaches 3 s, the guard stops the newest eligible paused job holding at least
64 MiB. That job exits `137` with `guard.stopped` set to `true` in the receipt. Swapless
hosts, partial pauses where another non-VM job still runs, and states with no eligible
stop victim do not enter the full-swap stop path and follow the normal recovery rules
instead. Jobs that hold a tenth of the RAM of all
eligible victims come first. Outside the low-memory state, the guard stops nothing, and
jobs stay paused until the stall ends. Once pressure drops and the full-swap stop path
is not active, the guard resumes jobs in growing batches. It resumes virtual machines
first and then the first paused job whose swapped memory fits available room. When no
job works, no paused job fits, and the guard has left its low-memory state, the first
paused job resumes even if its swapped memory exceeds that room. No job waits for one
that hardly uses the processor, like a development server. While another job works, a
job that has waited 2 minutes moves to the front and resumes even if it does not fit.
When no job works in the low-memory state and the full-swap stop path is not active, a
fitting paused job still resumes first. Only when no paused job fits does the
longest-paused job move to the front and resume after 2 minutes, so no paused job stays
frozen forever. While memory
is short and swap is above the one-fifth floor, Cede moves the memory of paused jobs to
swap so other jobs keep RAM. Repeated pauses soon after a thaw back off the calm wait up
to 12 s instead of stopping a job straight away. With normal 100 ms readings, 10 paused
jobs that fit resume within 18 s once calm when the full-swap stop path is not active.
Late readings, swapped memory that does not fit available room, or an active full-swap
stop path can lengthen or replace that recovery. Adopted service
jobs may be paused and resumed, never stopped. A job started with `--vm` is
never stopped either, and its turn to be paused comes after the other jobs. If pressure readings fail for
1 s, or no usable reading arrives for 5 s while jobs are paused, the guard
thaws paused jobs and reports when it cannot act until readings return.
`status` and `doctor` report whether the guard is running, whether its memory
is locked, and whether pressure readings are working. Set `LimitMEMLOCK` in a
systemd user unit if the session default is too small to lock the guard's
memory. `status`, `inspect`, and `explain` mark a live paused job as paused
without adding a new state value, and saved receipts record `guard` (`stopped`,
`pause_count`, and `pause_total_ms`) when the guard confirms the result. Direct
`cede run` without `--service` is not covered by the memory guard.

Closing a terminal can still close a pipe or stop the service itself.
This test does not install a login service or support terminal reattachment.
Use `scripts/check --linux` for a repeatable test without timing the disconnect.

## Let agents use Cede without telling them

An agent has to remember to type `cede run`. A link does that for it. This works on
Linux, and needs `cede` in your `PATH` and a running `cede serve`. Make links to `cede`
with the names of the build and test programs that you have, in a folder of their own:

```sh
mkdir -p ~/.local/share/cede/links
for name in cargo go make npm npx pnpm pytest python3 uv; do
  command -v $name >/dev/null && ln -sf "$(command -v cede)" ~/.local/share/cede/links/$name
done
```

Then put that folder first in `PATH` for your agents. For Claude Code, add this to
`~/.claude/settings.json`:

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "echo 'export PATH=\"$HOME/.local/share/cede/links:$PATH\"' >> \"$CLAUDE_ENV_FILE\""
          }
        ]
      }
    ]
  }
}
```

The agent still types `cargo test`, and the tests now run as a job. Its permission rules
still match, because the command did not change. Links also work inside scripts.

- Heavy uses become jobs, such as `cargo test`, `go build`, `npm run lint` and
  `uv run pytest`. Cede runs them as `cede run --service --stop-on-disconnect --wait 1h
  --need-mib 512` would, with a label such as `cargo-test`. It prints the receipt ID only
  if it has something else to say about the job.
- Other uses run as if there were no link, such as `cargo fmt`, `npm install` and
  `python3 script.py`. So do uses that Cede is not sure about, such as `make deploy`, and
  anything with `--watch`, which would never end.
- You can make links for other programs too, such as `ninja` or `gradle`. For a name that
  Cede does not know, every use is a job, except with `--help`, `--version` or `--watch`.
  So choose programs that do heavy work and then end.
- A link inside a job starts no second job. So to ask for more memory, type
  `cede run --service --need-mib 4096 -- cargo test` as before.
- If the agent runs commands in a sandbox, as Claude Code and Codex can, or has a memory
  limit of its own, the program stays inside it and Cede does not manage it. The service
  refuses some other sandboxes.
- If the service refuses a heavy use or is not running, nothing starts. The message names
  the real program, so the agent can choose to run it without Cede.
- While Cede holds new jobs back, such as after `cede pause`, a heavy use waits for up to
  an hour and then exits `75`.

These do not go through a link:

- A program that is started by its path, such as `./gradlew` or `.venv/bin/pytest`.
- A program from a folder that comes earlier in `PATH`, such as that of a virtual
  environment that the agent activates later.
- A link with a name that starts with `cede`. That is Cede itself.

## What Cede does not control

Cede queues, pauses and stops only the jobs of `cede serve`, and it sets limits only on
commands that start with `cede run` or a link. It cannot limit or pause these:

- Programs that start without Cede, such as an agent session, a browser or a database.
  What they use now lowers the free memory that Cede sees. `cede status` shows the
  largest groups. Agents that share one terminal or service show up as one group.
- Virtual machines and containers that start without Cede. If the system libvirt runs a
  QEMU machine, Cede counts its full size. It counts the others with what they use now.
  Docker starts a container outside the job that ran `docker`.
- Files in `/tmp` while `/tmp` is in memory. Cede counts them and never deletes one. A
  job without a `TMPDIR` of its own gets `/var/tmp`, but a program can still write to
  `/tmp` by name.
- Jobs of other users, or of a second service with another state directory.

The memory guard also leaves direct runs alone, which are `cede run` without
`--service`. If programs outside Cede fill the memory, Cede can hold back new jobs and
name the largest groups. It cannot free that memory.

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

Install Rust with rustup, Bash and ShellCheck. The Linux checks also
need jq, Python 3 and a systemd user session.

```sh
scripts/check
scripts/check --linux
```

The first command checks formatting, Clippy, the locked build, public CLI
behaviour, copy and the memory and queue policy.

Use the second command on Linux. It adds real scopes and interrupts one test
launcher to check that a missing result stays unknown. Set `CEDE_TEST_SLICE`
to an existing bounded user slice to test its parent limit.

[Vision](VISION.md) · [Design](docs/DESIGN.md) · [Architecture](ARCHITECTURE.md) ·
[Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0](LICENSE)

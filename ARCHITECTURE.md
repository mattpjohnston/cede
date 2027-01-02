# How Cede decides whether to run a command

## Memory limits and scope verification

For a direct `cede run` without `--limit-mib`, Cede runs the command in its
current Linux cgroup and refuses to start if it cannot verify a finite limit in
the visible cgroup v2 tree. Through `cede serve`, each job runs in a transient systemd
scope under a work group. The work group is a child of the service's user slice.
For a service in `app.slice`, it is `app-cedejobs.slice`. Cede also uses that
group when the service has no usable user slice. The service and guard run
outside the work group. A limit on the service's own scope bounds those
processes. Limits on the work group's ancestors also bound the jobs.

Cede sets runtime `MemoryMax` to total RAM minus the host reserve and
`MemorySwapMax` to four fifths of total swap, because the memory of paused jobs goes
there. Linux limits are rounded down to whole pages. `cede serve --max-memory-mib N`
can lower the RAM cap. On the next
admission sample after a change in total RAM or swap, Cede updates the caps.
It verifies the settings in cgroupfs and refuses to launch if it cannot verify
them. If someone stops the group or loosens its limits, `status` and `doctor` say
so, and Cede sets the group up again before the next job starts. Cede may
reset a limit on the group that someone made tighter by hand. For a lasting RAM
cap, use `--max-memory-mib` or limit a parent slice. For a lasting swap cap,
limit a parent slice. The hard caps are a backstop. Admission still checks free memory and all
bounded ancestors. With `--limit-mib`, the job scope also sets its own
`MemoryMax` and `MemorySwapMax=0`. Otherwise it inherits the work group's
limits. A caller's memory limits must remain in force in either case.

With `--limit-mib`, Cede asks the systemd user manager for a transient scope
under the caller's nearest user slice, with `MemoryMax` set to the requested
limit and `MemorySwapMax=0`. A new systemd scope can sit beside a bounded
caller scope and drop that caller's limit. Cede checks that every bounded
ancestor of the caller remains an ancestor of the new scope. Before executing
the command, an internal helper inside the new scope verifies the cgroup path,
the `memory` controller, the applied `memory.max` value, and every bounded
ancestor and its ceiling. When `memory.swap.max` is present, the helper
requires it to be zero. If `memory.swap.max` is absent while host swap is
enabled, the helper refuses to launch. Cede passes command arguments over a
private Unix socket instead of the `systemd-run` command line so systemd does
not expand variables in them. If any check fails, the helper exits without
starting the command.

Before starting a command, Cede raises `/proc/self/oom_score_adj` to `1000` so
the command and its children inherit it, without lowering a higher score. Scope
helpers raise their own score before `exec`, so `cede serve` and `cede __guard`
never change theirs. Direct `cede run` without `--limit-mib` raises its score
for `spawn` and restores it straight after. On failure, Cede starts the command
anyway and warns once in the service log or on direct stderr. This affects only
the Linux kernel OOM killer. `systemd-oomd` ignores `oom_score_adj` and kills
eligible cgroups by swap usage above 5% or reclaim activity. It honours
`ManagedOOMPreference` only for root-owned cgroups on swap, and also for
same-owner cgroups under a monitored ancestor on memory pressure.

The Linux reader checks each visible ancestor for both the `memory.max` hard
limit and the `memory.high` throttle. Admission requires at least one finite
`memory.max` hard limit in the visible tree, and creating a new scope preserves
every bounded ancestor's finite `memory.max` and `memory.high` values. The
smallest finite `memory.max` or `memory.high` sets the ceiling. A sibling may
use part of the parent's budget, so Cede also checks `memory.current` at each
limit. That reading includes file cache. Cede treats only clean cache on the
kernel's inactive list as free. It first subtracts all mapped pages, dirty
pages and pages being written. Active cache and memory-backed files count as
used. If Cede cannot read the breakdown, it counts all of `memory.current` as
used and says so in the receipt. Linux may keep a file on the inactive list
even when builds read it often. Dropping it costs a disk read, not data.
Cede holds new work while host disk pressure is high. Cede uses the smallest
remaining allowance across both `memory.max` and `memory.high` on every visible
group, or the host's available memory after a 15% reserve, whichever is lower.
The reserve is a starting estimate, not a guarantee.

While the service has no job that is starting, running or adopted, it keeps a
third of the reserve, 5% of RAM, when it decides whether one more job fits. No
Cede job can end and free memory then, so a job that is slightly too big would
wait until its time runs out. The scheduler applies the rule to one job at a
time, so two waiting jobs cannot both start in the reserve. The cost is that
other programs have less room while that job runs. The memory guard still
compares `MemAvailable` with the full 15%. Direct runs, the work group limit and
the check whether a request can ever fit also use the full 15%. A receipt's
`memory.reserve_bytes` is the reserve that its decision used, so Cede can check
older receipts, which recorded the full one, with the same arithmetic.

Cede records the binding
limit as `memory_high`, `memory_max`, or `host_memory` in the receipt and shows
it in text and JSON output.

On Linux, every host memory check scans `/machine.slice` for
`machine-qemu*.scope` virtual machines before reading `MemAvailable`. With no
virtual machines, this is one directory read. For each running machine, Cede
reads the `-m` size from its QEMU process without keeping any other
command-line text and reads `anon` plus `shmem` from the scope's `memory.stat`.
The service caches each machine's size in memory by group name and inode until
the group disappears, and retries failed reads on the next sample. Free host
memory drops by the sum of `size - used` clamped at zero, while
`MemAvailable` stays unchanged and the virtual machine total sits in optional
`memory.vms`. If Cede cannot read a machine's size or use, it reports
that machine as uncounted and does not refuse all work. The memory guard still
uses real `MemAvailable` and never touches these virtual machines. A virtual machine
that runs as a Cede job is different, see "Emergency memory guard".

A direct `cede run` holds an exclusive file lock on the state directory so one
direct command runs at a time. When running through `cede serve`, active
workloads take a shared file lock and reserve requested bytes atomically inside
the service. The service subtracts competing reservations from headroom so two
idle requests cannot reserve the same memory. When a client descends from an
active workload, the service counts the larger of the parent reservation and
the sum of its child reservations. Any nested demand above the parent
reservation adds only the excess. Reservations release only after
`cgroup.events` confirms `populated 0`, or after a deferral or failed launch
with an empty cgroup. After `cgroup.kill`, Cede keeps waiting on
`cgroup.events` until the cgroup is empty, printing one diagnostic after five
seconds while leaving the receipt unresolved and holding the reservation.

A running job's memory has already lowered the free memory, so the service
holds back only the part of each reservation that the job has not used. It adds
up the private memory of the job's processes from `/proc` before it reads free
memory. It credits only memory used inside the work group. Adopted jobs keep their full
reservation, including jobs that still run in the old parent slice. Use
above the reservation adds nothing. A parent's use never counts against the
share its children reserved. Shared memory, swap, pages the job marked as free,
detached processes and anything Cede cannot read do not count as used, so their
share stays held back. Once the scheduler admits a service job, the check before
`exec` verifies the cgroup, enforced limits, caller limits, and fixed ceilings
without refusing for free memory. The scheduler already holds the reservation,
leaves part of host memory spare, and runs the memory guard for stalls, so a
brief drop before launch must not undo admission. Direct `cede run` has no
scheduler and still rechecks free memory before launch. Each measurement is a
sample, and processes can start or exit while Cede takes it. Waiting requests
share one for up to half a second, because reading many processes takes time. A
job that frees memory and then takes it back between two checks can still push
the group to its limit.

Without `--wait` (or with `--wait 0`), competing requests that do not fit
return immediately. With `--service --wait <duration>`, Cede first checks
whether the request can ever fit the cgroup ceiling and host memory minus the
full 15% reserve when idle. Requests that cannot fit even when idle are refused
immediately without queueing. Feasible requests enter an in-service wait queue
with their request ID and deadline without reserving capacity while waiting.
When a running workload releases its reservation, a queued workload is
cancelled, or external memory usage drops during bounded polling, Cede rechecks
current limits and promotes eligible queued entries atomically into active
reservations. Queued admission uses arrival order with bounded backfilling
(at most one bypass per earlier waiting entry) so a large waiting request does
not block one smaller job and a stream of smaller jobs cannot starve the large
request. Zero-delta nested children covered by an active ancestor reservation
can proceed without deadlocking behind unrelated queued requests. For children
that need extra memory, Cede treats all reserving ancestors of waiting and
arriving requests as one group. When more requests can wait than the queue
has room for, Cede counts only enough to fill the open places, in arrival
order. Every request also counts while Cede decides that request. An
earlier waiter holds back a child only if
that waiter could start with nothing running in Cede except those ancestors.
That check keeps current memory used outside Cede, any parent use above its
request, the running place limit, and earlier capped waiters. If that waiter
could not start even then, a child of a running job may pass it without using a
bypass. Outside requests stay behind it once its one bypass is used. Cancelling a
queued workload or letting its deadline expire removes it from the queue and
writes a final receipt so freeing capacity later never starts it. Separate
users, different state directories and children from direct launches that
outlive Cede can consume memory outside this check.

## Record the decision before starting the command

Cede saves a receipt with a random ID. If the request fits, Cede records
`uncollected` before starting the child. Only a result from the operating
system can establish a launch failure, an exit or a signal. A signal alone
does not explain why the child died.

A receipt can name the cause in `termination`, beside an unchanged `outcome`.
Cede writes it only for a job in its own scope, and only with evidence:

- `job_limit` or `shared_limit`: the kernel's counters show a kill in this job,
  and which memory limit ran out. The limit's cgroup and size are recorded when
  known.
- `systemd_oomd`: systemd-oomd marked the job's cgroup, or the user journal
  names the job's unit.
- `memory`: a process in the job was killed for memory, but Cede cannot tell
  which limit ran out or whether the whole host did.
- `owner_cancel`: Cede accepted a cancel before the job exited and found no
  memory kill. It does not prove that Cede's signal ended the command.

Memory guard stops record `guard.stopped: true`, and disconnect stops record
`stopped_on_disconnect: true`. Cede leaves `termination` absent for both so
older builds still read the receipt.

For a job in its own scope, Cede reads cgroup v2 `memory.peak` and, when
present, `memory.swap.peak` through file descriptors pinned before launch. The
exact value is the one read after no process remains in the group. systemd
removes an empty scope at once and often wins that race, so Cede also reads the
files while the job runs: after 50 ms, then less often, up to once a second. If
it misses the last reading, it saves the one before with `at_least: true`.
Adopted jobs get only the last reading. None of this delays the exit code.
Linux keeps no peak without file cache, so the same readings also add up what the
job holds itself, and the highest sum is saved as `own_bytes`. It is a minimum,
because a short spike can fall between two readings. In RAM that is `anon` plus
`shmem` from `memory.stat`, or `active_anon` plus `inactive_anon` if that is more,
and then `sock` and `kernel` less `slab_reclaimable`. In swap it is
`memory.swap.current` less `swapcached`, because a page can be in RAM and in swap
at once. Linux keeps the copy in swap when a job reads a page back, and it can keep
a page in RAM after it wrote it to swap. Only the two page lists count the second
kind. Linux cannot show both files at one moment. So Cede reads the swap before and
after and uses the lower figure. The sum can still be a little too high if a job swaps
out and in at that moment. An adopted job has no `own_bytes`, because its group is
empty by then. `memory.peak` is the highest memory
charged to that group, including private memory, file cache, shared memory, and
kernel memory. Cede saves those byte counts in the optional `peak` field of
schema 3 receipts so older builds ignore the unknown field and earlier schema 3
receipts still read. Direct runs in an inherited cgroup leave `peak` out
because the group holds other processes too. When a file is missing,
unreadable, or gone before Cede reads it, Cede omits the value rather than
writing zero.

systemd can remove a scope before Cede reads its counters. Cede then checks the
parent slice's counters, and asks the user journal about this unit only if they
show a kill. While waiting, Cede reads the active user journal file with
`journalctl --file` so retries do not scan older archives. If that file cannot
be read, or if it still has no match near the end of the wait, Cede falls back
to `journalctl --user` so archived records are still found, then watches the
active file for the rest of the wait. The
journal can lag, so Cede asks again for up to 5 seconds if the job ended with
signal 9, or half a second if it ended another way. The parent's
counters name the job's own limit only when this was the only kill under that
slice. If the job had no limit of its own and exactly one shared limit ran out,
Cede names that one. If both the job's limit and a shared limit ran
out, or Cede cannot read a shared limit, the cause is `memory`. Without proof
of a kill there is no `termination`.

Cede serialises updates to the receipt directory. It writes a private temporary
file, syncs it, renames it and syncs the directory. Only canonical lowercase
hyphenated `<uuid>.json` regular files count as valid receipts. On Linux, Cede
opens receipt files with `O_NOFOLLOW` and `O_NONBLOCK` and checks the open
descriptor, so it never follows symlinks or blocks on non-regular entries. On
macOS and Windows, offline reads check file type before opening without those
flags. When space runs out, Cede removes the oldest completed records first and
leaves unresolved, damaged, unsupported, and non-regular entries untouched. If
256 records remain after pruning completed ones, Cede refuses the new launch.

When reading or saving a receipt, Cede checks the ID, schema, memory arithmetic
and outcome. A consistent receipt does not prove who wrote it. Cede supports
only schema 3. Schema 3 records each visible finite limit and its usage,
starting with the innermost group. The lowest limit and the least free memory
can come from different groups, and Cede checks both against the saved readings.
Schema 3 includes the verified boundary record with the leaf cgroup and whether
Cede created or inherited it. For a service job admitted with `--limit-mib`,
the admission check runs before the scope exists. Its receipt records only the
shared ancestor limits measured at admission, while
`boundary.requested_limit_bytes` and `static_limit` record the verified scope
limit. Receipts saved while a virtual machine is running also record optional
`memory.vms` and subtract its held-back memory from `headroom_bytes`. Going
back to an older build may require moving those receipts out of the
state directory. It also lists which processes the limit covers and which it
leaves outside. Each cgroup limit entry records optional
`high_bytes` and `reclaimable_bytes`. Memory readings record optional
`reserved_used_bytes`, `vms`, `binding_limit` for check-time headroom, and
`static_limit` for idle feasibility. Each limit object names its kind as
`memory_high`, `memory_max`, or `host_memory`, along with the cgroup path when
applicable and the byte limit. Earlier schema 3 receipts without optional
readings remain readable without inventing missing values. If Cede finds a
receipt with an unsupported schema, a damaged receipt, or a non-regular
`<uuid>.json` entry, it reports the file without modifying or deleting it, and
`status` and `inspect` still show other valid receipts.

## What the checks establish

The Rust policy, scheduler, and guard rules in `src/lib.rs`,
`src/scheduler.rs`, and `src/guard.rs` have no OS dependencies.
`tests/policy.rs` compares admission decisions with an independent sum in wider
integers and checks the bounded-wait rules. `tests/scheduler.rs` runs random
event traces against a reference model for reservations, queueing, fairness,
cancellation, teardown, and worker death. Unit tests in `src/guard.rs` check
every boundary and run random sequences against the guard safety and liveness
invariants. Those tests say nothing about the accuracy of a kernel reading or a
race between processes. Linux tests exercise those boundaries with real
commands.

## Who collects the exit

On Linux, `cede serve` holds an exclusive owner lock. A client that selects
`--service` sends one request over a private Unix socket. Both processes
check the peer's user ID. There is no fallback.

The client can be in any cgroup. It states its cgroup and process start time,
and the service compares both with `/proc`. If they differ, the client exited,
moved or lost its process ID to another process, and Cede refuses the request.
Once verified, the service resolves any active parent job once and refuses
admission if that parent exits or is stopping before the child is admitted.
Every service job runs in its own transient scope under the work group, with `MemoryMax` and `MemorySwapMax=0` when `--limit-mib` is set or
without its own memory limit otherwise. Every cgroup above the client with a
finite `memory.max` or `memory.high` must also be above the command.
Otherwise the command would escape a limit, so Cede refuses it. Cede checks
again just before launch, because a limit can change while a request waits.
If the client's cgroup has gone, Cede checks the ancestors that remain. Cede
does not carry over the CPU, I/O, process count or swap limits of a cgroup.

A command would also escape the client's sandbox. So the service refuses a client
that seems to be in another sandbox or container, or that it cannot check.
[docs/SECURITY.md](docs/SECURITY.md) says what it compares and what that can miss.
The kernel hides a client that has a capability the service lacks, so the client
first drops its capabilities.

The client sends its environment in a sealed memory file, which nothing can
change afterwards. The command gets exactly that environment and none of the
service's own. For a new scope, Cede passes the file to the helper inside the
scope, not to `systemd-run`. Cede never puts the environment in a receipt, a
log or an error.

The same file holds the client's umask, nice value and `ulimit` limits. The parent
process of a job does not take them on, because a low limit could stop it from saving
the output or the exit. It starts `cede __start`, which reads the file, takes them on and
then becomes the command. That process says when it is ready. If it fails before that,
the job counts as not started, unless something was already stopping the job. Its own
environment is empty, because every program acts on variables such as `LD_PRELOAD` as it
starts, and here only the command may do so. If the service may not give a high limit,
the command gets the highest that it may give. If it may not give a high priority, the
command keeps the priority of the service.

There is one addition. If `/tmp` is a `tmpfs`, `/var/tmp` is writable and not a
`tmpfs`, and the caller set no `TMPDIR`, the job gets `TMPDIR=/var/tmp`. Files
left in a `/tmp` like that still use memory after the job has ended, and then no
reservation covers them. Cede creates no folder of its own in `/var/tmp` and
deletes nothing. Direct runs do the same.

The service enforces separate bounds on running and waiting work. Running counts
every job holding a reservation, including adopted jobs and nested children. The
default bound is 16 running jobs, set with `cede serve --max-running N` from 1
to 64. Memory still decides first, and the running bound stops excess launches
when memory is free. Up to 64 feasible requests can wait in the queue without
using a running place. When 64 requests are waiting, the service refuses another
request that would wait with exit code 1 and reports how many are waiting
without starting anything. A nested child whose active ancestor already holds a
running place may go past `--max-running` by at most 32 in total; beyond that it
waits or defers as `busy` like any other request. Such a child is never held
behind a queued request that lacks only a running place, and does not use up
that request's bypass allowance. A place frees when any job ends, which can take
hours. Requests waiting for memory follow the ancestor rule above. The socket
accept loop reserves 8 connection slots for control queries and cancellation
above the run-handler cap
(`max_running + 32 nested + 64 waiting + 8 margin`). Idle connections up to the
combined handler cap still reach the socket limit. At startup, `cede serve`
raises its soft `RLIMIT_NOFILE` up to the hard limit so it holds the open file
descriptor budget for those bounds (1,888 descriptors at the default 16 running
places, up to 3,040 at 64). If the hard limit is lower, Cede reduces the
running, nested, and waiting bounds to fit the open file descriptor limit and
warns on stderr. If the limit is below 192 descriptors, `cede serve` refuses to
start with exit code `78`. Each launch request sends the
working directory, the client's cgroup and start time, the arguments and four
file descriptors in one packet of at most 64 KiB. The environment can be up to 4
MiB. Read-only `status` and `inspect` queries require the same user ID so a user
can reconnect from another terminal. Cancellation requires the same user ID and
the service's private `owner.token` verified in constant time. For running
workloads, the service opens a Linux `pidfd`, records `/proc/<pid>/stat` start
time, and pins open file descriptors to the job's cgroup directory,
`cgroup.events`, and `cgroup.kill` before launch. Cancellation checks the target
identity, reports `cancel_pending`, and sends one `SIGTERM` round to every
process in the job's cgroup through verified `pidfd`s. If the first process
exits just as a matching cancel arrives, Cede still accepts the cancel and stops
any processes that remain in the job's cgroup. The job thread then waits a fixed
2 second grace period without sending another `SIGTERM` round, and writes to
`cgroup.kill` if processes remain. Cancelling a job also stops running jobs it
submitted in sibling scopes and cancels any queued jobs it submitted. The same
cgroup teardown runs when a job's first process exits while other processes
remain in its cgroup. By default, a client disconnect does not stop a running
job, and stopping the service leaves running scopes intact. A stop that is under
way is finished first, so that a job which ignores `SIGTERM` does not outlive its
cancel. After 10 seconds the service leaves a job that still has a live process to
the next service. Once
the scope is empty, the service stays until the result is saved. When a client
passes `--stop-on-disconnect` with `--service`, the existing connection thread
watches the client Unix socket for `POLLRDHUP`, `POLLHUP` or `POLLERR` with no
heartbeat, signal protocol, or extra thread. If the socket closes while the job is queued,
Cede removes it from the queue and writes a final `cancelled` receipt with
`stopped_on_disconnect: true`. If the socket closes while the job is preparing
or starting before launch, Cede aborts the scope without starting the command
and records `launch_failed` with `stopped_on_disconnect: true`. Once the
service releases launch to the scope helper, a very short command can still run
if its client dies during startup. The service then tears the scope down and
records the actual exit or signal instead of claiming nothing started. The helper
can hang at that point, for example when the program is on a dead network mount.
`cede cancel`, a lost client or a service stop ends the service's wait for it
after one more second. The job then counts as running, so the usual teardown or
adoption applies. If the socket
closes while the job is running or paused by the memory guard, Cede thaws the
scope if needed, rechecks whether the command already exited on its own, and
otherwise runs the same single `SIGTERM` round, 2 second grace period, and
`cgroup.kill` teardown on the job and any descendants it submitted. Cede never
records a command that exits by itself before `SIGTERM` as stopped on
disconnect. If the command ends by itself and its client goes away before the last
receipt is saved, Cede still stops the jobs it submitted. After that, a lost
client changes nothing. Schema 3 receipts record optional `stopped_on_disconnect: true` and
leave `termination` empty unless a kernel memory kill or guard stop happened,
so older builds still read the receipt without a new enum value. The receipt
records the first process's exit result, and Cede saves the final receipt and
releases the reservation only once `cgroup.events` confirms `populated 0`. After
`cgroup.kill`, Cede waits with no deadline, prints one diagnostic after five
seconds, and leaves the receipt unresolved until empty so a restart adopts the
populated scope instead of dropping its reservation. For queued workloads,
cancellation removes the waiting entry immediately before launch, rejects any
`--expect-pid` or `--expect-start-ticks` filter, writes a final `cancelled`
receipt, and reports state `cancelled`. On Ctrl-C, the client sends a separate
`CancelWaiting` request, which the owner thread honours only while the job is
queued. An older service refuses it instead of stopping a running job. Only the
client's main thread says how the run ended and picks the exit code. When Ctrl-C
ended the wait, the client ends from SIGINT itself, so a shell loop stops too.
The Ctrl-C thread prints nothing. It waits for the send to finish, sends `CancelWaiting`
once the job ID is known, and closes the connection if the job has started or no
final answer comes in a few seconds. If nothing reads stderr, the main thread
can be stuck, so the Ctrl-C thread ends the client. Signals within one second are one
request to stop, because `timeout` sends two and npm passes on a Ctrl-C that the terminal
has already sent to every program. A later one ends the client at once.

With `--stop-on-disconnect`, that thread handles `SIGTERM` too, and closes only the
sending half of the connection. The service takes that for a lost client and stops
the job, but its answer still arrives. If the receipt then says that the job died from
`SIGTERM` or `SIGKILL` because its client left, the client ends from the signal that it
got itself, as the command would have. In every other case it exits with the code that
the service sent. After 10 seconds without an answer it says that the job may still run.

The service accepts only run protocol version 10 and control protocol version 6.
Run version 10 carries a 1 byte flags field after the version byte. Bit 0
selects `--stop-on-disconnect`, and the service refuses unknown flag bits. Any
other version receives a version mismatch error from either endpoint.

On restart the service checks stored receipts before accepting requests. For
each uncollected receipt from this host and user, Cede checks `cede-<id>.scope`
under the user slice tree. If populated, Cede adopts it before accepting work.
Service uncollected receipts record the first process ID and start time, so a
restarted service verifies that process at adoption and tears down leftover
child processes through the owner's teardown path once that process is
confirmed gone.
It holds full `requested_bytes`, one run slot, and shared `foreground.lock` with
zero credited memory use until `populated 0`. Adopted jobs above `--max-running`
are all counted until running jobs drop below the bound, while children of
adopted jobs can still run up to the nested cap. `status`, `inspect`, `explain`,
and `cancel` mark adopted jobs with `adopted: true` in JSON.
Unfiltered `cancel` runs one `SIGTERM` round, grace period, and `cgroup.kill`,
PID and start-time filters are refused, and requests from inside the scope run
as its children. Cede records an accepted `cede cancel` in `<id>.cancel` until
the final receipt is saved, so a restart does not lose `owner_cancel`. If the
scope is empty or gone with cgroupfs mounted, Cede holds nothing and starts.
Cede never replays a command. When an adopted job's scope empties, Cede saves
its peak memory, the exit that the job's parent process recorded, and any
memory-limit kill shown by the scope's `memory.events` counters or recorded in
`<id>.exit`. If the job ended before the restart, the service saves that exit
and termination cause at startup. If there is no such record, the outcome stays
`uncollected`. `status`, `inspect` and `explain` then
report `confirmed_not_running: true` and say that the exit status was lost. While
no service runs, they show a recorded exit without changing any file. Direct
runs keep the unknown outcome text. If
Cede cannot tell because of an unreadable cgroup, missing cgroupfs, non-scope
boundary, wrong host or user, unsupported schema, non-regular entry,
non-canonical UUID filename, or bad JSON, it changes no receipt, names the file
and what to do, and exits `1`. A second crash adopts surviving
scopes again. A restart forgets which job submitted which, so cancelling an
adopted job does not stop jobs it submitted before the crash. Cancel those by
their own ID. An adopted job has also lost its client socket, so Cede keeps it
running even if it was started with `--stop-on-disconnect`. The lock does not
reserve bytes across users.

Each service job has a small Cede process as the parent of its command, inside the
job's scope. The receipt names this parent as the job's first process. It waits for
the command, writes the exit code or signal to `<id>.exit` in the state directory,
and then ends in the same way. A running service collects that exit as before, saves
the receipt and removes the file. The file matters only if the service has gone.

- The parent outlives the `SIGTERM` of a cancel and a Ctrl-C to the service, so it
  can record how the command ended. It first puts the result in its process
  name, such as `cede-exit-0`. If a stop comes while the disk is slow, the service
  reads the result there and does not blame the stop. `cgroup.kill` ends both at once, and then the result can be lost.
- Its `oom_score_adj` returns to the value it had before the job, so when memory
  runs out Linux ends the command first.
- It holds none of the caller's streams, except to pass on kept output, and stays
  in `/`.
- Cede does not sync the file. A power cut can leave it empty, which counts as lost.
- The memory guard pauses it with the rest of the job. If something kills the
  command during a pause, Cede sees that when the job resumes.
- Direct runs have no such parent. The `cede run` client collects their exit.

With `--keep-output`, this parent also reads what the command prints. The command's
stdout and stderr are pipes, or one pipe if the caller sends both to the same
place. The parent writes each piece first to `<id>.out`, mode `0600`, and then to
the caller. If the caller goes away, only the second step stops.

- A slow reader slows the command, as it does without Cede. Once the client has
  exited, the parent gives up on a reader that takes nothing for a second.
- After the command ends, the parent reads at most one more full pipe. A leftover
  process cannot hold it up. It records the exit first, so a cancel or a guard stop
  that comes while the caller still reads does not hide the command's own exit.
- The file keeps its full length, and Cede frees the disk space of the old part with
  `fallocate`. An offset in the file is therefore an offset in the output, and the
  length alone says how much is gone. If the file system cannot free part of a file,
  the job does not start.
- Once the file has all the command printed, its mode becomes `0400`. If that never
  happens, because a write failed or the whole job was killed at once, `cede output`
  says that the end may be missing. A failed write does not stop the job.
- Bit 1 of the run flags asks for this. An older service refuses the request.

With `--label`, the receipt holds the label as the caller wrote it (bit 4 of the run
flags). Admission does not use it yet. It is there to learn what each kind of job needs.

Agents forget to type `cede run`. On one PC they started 1,021 heavy commands without it
in three days. So `cede` can also be a link with the name of another program, early in
`PATH`, as `ccache` can. A link would have caught 86% of those commands, and also the
heavy ones inside scripts. We did not use a hook that rewrites the agent's command. Such
a hook has to parse shell code, breaks the permission rules that match the command, does
not know whether the agent's shell is in a sandbox, and differs for each agent.

- `src/linux/link/uses.rs` lists the heavy uses of programs that agents often use for light
  work too. A use that Cede is not sure about is light. Missing a heavy one changes nothing,
  but a quick question must not wait for a long build. The list is short on purpose. A link
  with any other name is heavy, except with `--help`, `--version` or `--watch`, so people
  can add a program without a change to Cede.
- The label comes from that list and the name of the link, never from other arguments.
- A light use replaces the process with the real program, about 1 ms later than without
  the link.
- The link checks first whether a job would lose something that its caller has: a sandbox,
  a memory limit, or a file that Bash made for `<(command)`. Then the program runs in
  place, where these still hold. In every other case, Cede never falls back to a run
  outside its control. It refuses and names the real program.
- Inside a job, the outer job already counts all memory, so the program runs in place.
- The real program is the first one after the link in `PATH`. Version managers such as
  pyenv then look for the program after themselves by its name, and find the link again.
  So a link leaves a count for the links below it in `CEDE_LINK_VISITS`. If the same
  command line keeps coming back, the link goes on to the next program in `PATH`. It does
  not do so the first time, because a script can start itself again on purpose. If there
  are 50 links above it, it stops with exit 126.

With `--key`, the receipt holds the key and the SHA-256 of the working directory and
the command. There is no other list of keys, so a key and its job cannot disagree, and
a key goes when Cede deletes the receipt.

- The service takes one request with a key at a time, until the scheduler has the new
  job. It looks at the active jobs first and at the receipts second. A job stays active
  until its last receipt is saved, so it is always in one of the two.
- A new request can still be rejected without a receipt until the first memory reading.
  A second request with its key waits for that decision.
- Cede saves an `uncollected` receipt before it starts a command. If the service dies
  after that, the key stays taken, because the command may have run. A receipt that
  says the command never started does not count.
- If Cede cannot read a receipt, it refuses a new key, because that job might have it.
  Receipts older than schema 3 cannot have a key.
- The service answers with the ID of the first job. The client then does what
  `cede wait` and `cede output` do, so a second caller takes no place in the service
  while it waits. A request from inside the job that has the key is refused, because it
  would wait for itself.
- The hash has to stay the same between builds, which the hash in the Rust standard
  library does not promise. That is why Cede depends on `sha2`.
- Bit 2 of the run flags says that a key follows. An older service refuses the request.

`cede wait` looks at the job four times a second and changes nothing. A final
receipt ends the wait. While the job's scope has a live process, the job is
running, and the wait does not need the service. Otherwise it asks the service,
which alone knows a waiting job and may still be saving the last receipt. If no
service holds the job, the exit recorded by the job's parent counts.

- A service that is busy, stopping or just gone may still have the result, so the
  wait goes on. Any other error ends it at once.
- A service that is stopping takes no requests while it saves its last results. To
  see that it still runs, `cede wait` looks for a lock without taking it. `cede serve`
  therefore holds a second lock on `owner.lock`, a POSIX record lock, which another
  process can query with `F_GETLK`. The query cannot make a starting service refuse.
  Linux drops the lock when the process ends. Only then, with no result, is the
  result lost.
- The time left limits each pause and each question to the service. The last look
  only reads files. Even `--timeout 0` asks once, for up to 250 ms, because only the
  service knows a waiting job.
- The timeout exits `124`, because `75` says that nothing started and could lead a
  caller to run the job twice.

When `NOTIFY_SOCKET` is set, `cede serve` sends `READY=1` over a Unix datagram
socket only after recovery completes and `owner.sock` is listening, and sends
`STOPPING=1` when stopping. On `SIGTERM`, `cede serve` unlinks `owner.sock`,
refuses queued requests with a plain reason and final `aborted` receipts,
leaves running and adopted job scopes alive, and exits `0`. `SIGINT` keeps its
default OS termination. Clients whose running job outlives the service report
that the outcome is unknown, name the receipt, and warn not to retry
automatically. A refusal that a restart certainly cannot fix exits `78`, to match
systemd `RestartPreventExitStatus=78`. Every other failure exits `1`, including
any failure to check saved jobs, because a brief lack of memory or file handles
can look like a bad receipt.

## Service runtime threads

Inside `cede serve`, one scheduler owner thread holds `SchedulerState` and reads
events from a channel. No mutex or condition variable guards scheduling state.
The owner thread never reads files, cgroup controls, or `/proc`, and it never
launches or signals processes. Sending commands to connection and control
threads never blocks the owner thread on a slow client. While a wait timer is
armed, the owner thread wakes at least once a second and checks Linux boot time
so system suspend does not delay wait deadlines.

One sampler thread reads host memory, cgroup limits, and per-job private memory
usage, and it coalesces overlapping sample requests into the latest generation.
The sampler thread also holds the shared `foreground.lock` file lock while any
service workload holds a reservation, and releases that lock once no workload
holds a reservation. Stale samples from an earlier generation never admit work.

One guard supervisor thread spawns and watches the hidden `cede __guard` child
process off the owner thread, forwards job additions and removals over
non-blocking pipes, thaws tracked job scopes if the guard dies, and restarts
the guard under the per-minute cap. It also tells one parking thread which jobs are paused.
That thread moves their memory to swap while RAM is short, which can take long on a slow
disk and must not hold up the supervisor.

Each socket connection runs on its own thread and carries out the I/O work that
the owner thread requests: scope preparation, receipt saves, launch release,
process watching, single-round cancel signaling, and cgroup teardown. One
watcher thread polls adopted scopes' `cgroup.events` off the owner thread, sends
`ScopeTornDown` when each empties, and exits once none remain. Control
queries such as `status`, `inspect`, and `cancel` read live cgroup limits on the
calling connection thread instead of the owner thread.

A connection thread stays alive until the owner thread removes its job and sends
completion. If the first receipt save fails before launch, the connection thread
still aborts the prepared scope, confirms the cgroup is empty, and releases the
reservation and run slot. If a connection thread panics or returns early, a drop
guard notifies the owner thread with `WorkerDied`. A thread that dies during
scope preparation aborts and empties its scope before notifying the owner
thread. When a live scope may still contain processes, a separate cleanup thread
tears down the cgroup while the owner thread keeps the reservation until empty
and records no fabricated outcome.

If the owner thread or the sampler thread dies, or if the service cannot start a
detached cleanup thread, the service records the fatal error, wakes the accept
loop through an `eventfd`, closes pending job and control channels so active
clients fail instead of hanging, refuses new requests, and exits with that
error. Connection threads also check service health immediately before releasing
`GO` so a buffered command from a dead owner never starts a command.

## Host pressure, disk space, and pause holds

Cede holds new work under five conditions. Except when the emergency memory
guard has paused running jobs, jobs that are already running or already
starting carry on.

- The owner ran `cede pause`, which writes `paused.json` in the state directory
  atomically like a receipt. `cede resume` removes that file.
- The emergency memory guard has paused at least one running job. New work
  stays held with `hold.kind` set to `memory_guard` until no job is paused.
- Memory pressure (`full avg10`) rises above 20.00%, and stays held until it falls
  below 10.00%. This is the pressure of the whole PC in `/proc/pressure/memory`. Linux
  counts a program that waits at its own memory limit there too, although the PC may
  have plenty left. So while `MemAvailable` is at or above the 15% host reserve, Cede
  uses the pressure of the work group around its jobs instead, if that is lower. If it
  cannot read that, the pressure of the PC counts. Beside a direct run there is no other
  job, so pressure holds one only when memory is below the reserve.
- Host disk pressure in `/proc/pressure/io` (`full avg10`) rises above 60.00%,
  and stays held until it falls below 30.00%.
- Free disk space on the state directory filesystem or the job's working
  directory filesystem falls below 5 GiB or 5% of total space, whichever is
  smaller.

`paused.json` is the only source of truth for pause state. The sampler reads it
on each regular check, direct `cede run` reads it once, and `status` and
`doctor` read it even when the service is stopped. The pause survives a service
crash and restart. Pausing twice keeps the first pause time and changes nothing.
Resuming when not paused changes nothing. Unlike pressure and disk readings, an
existing `paused.json` that Cede cannot read is treated as paused and reports
why, because the owner asked for it. A resume takes effect on the next regular
check without a new control message. When pause and another hold are active at
the same time, `status` lists both, and a receipt records `paused` because new
work cannot start until the owner runs `cede resume` even if pressure clears.

Full swap alone never holds work. A request with `--wait` enters the queue with
the hold detail. A request without `--wait` exits 75 with `outcome.reason` set
to `busy` and the hold detail in the optional `hold` field so schema 3 stays
readable by pre-hold binaries. A job that waited for a hold and then ran keeps
that `hold` field in its saved receipt. Direct `cede run` without `--service`
runs the same hold check once. A child submitted by a running job is held too,
including while paused. A parent that waits synchronously for that child stays
running and holds its memory until the hold lifts or the child's wait deadline
expires.

A waiter held only by its own working directory filesystem keeps its place in
line, does not hold back other jobs or children, does not use or enforce a
bypass, and does not start pacing. A job submitted while a sample is already in
flight waits for the next sample to check its working directory rather than
running unchecked.

After a host hold ends, the scheduler rechecks all limits and spaces waiting
starts at least two seconds apart on its own clock and timer. This ends when the
queue is empty, when only jobs held by their own working directory are left, or
when another host hold begins. Requests that arrive during that two-second
gap either queue or exit 75 with `outcome.reason` set to `busy` and `hold.kind`
set to `pacing`. Host readings carry a monotonic timestamp taken before reading
so an older sample never clears a hold set by a newer `status` reading. If Cede
cannot read pressure, `status` and `doctor` report the error and Cede carries on
without that pressure hold. Kernels without PSI still work.
In the service, each filesystem has at most one probe worker. Cede takes the
state directory's device number from the startup permission check and gets
working directory device numbers when pinning those directories. Callers wait
up to 500 ms for a shared result. A stuck call keeps its worker until it returns,
and other filesystems can start their own probes, up to 256 workers in total.
When a probe fails or times out, Cede uses the last successful reading for that
filesystem if one exists, including any disk-space hold. `status` shows the
state directory error alongside the last reading when it has both.
`status` reports any active hold, its reading, and its level even when nothing
is waiting.

## Emergency memory guard

While host holds stop new launches, `cede serve` also runs a separate hidden
`cede __guard` child process in the service's own cgroup to protect the PC from
running service jobs. Direct `cede run` without `--service` is not covered. The
guard uses one thread, no async runtime, bounded buffers allocated at start,
and no disk access after startup. Before reporting `ready`, it calls
`mlockall(CURRENT | FUTURE | ONFAULT)`. If memory locking fails, the guard
keeps running and `status` and `doctor` report that its memory is not locked.
If the guard has not reported `ready` within 5 s of service start, `status`
and `doctor` report that it is still starting until `ready` arrives.

The service and guard speak a non-blocking line protocol over stdin and stdout.
The guard writes a single ordered FIFO output queue so pipe order matches the
order events happened. On overflow, it drops the oldest non-critical notice and
never drops `ready`, `stopped`, or `removed`. Once a job's command has been
released and is running, the service sends `add <id> <cgroup_path>`, then
`adopted` for an adopted service job or `vm` for a job started with `--vm`, then
the parent job ID if there is one. The service
never registers a job while the scope helper still waits for `GO`. When a job
cancels, tears down, or exits, the worker or cancel thread sends `remove <id>`.
The guard accepts only verified `cede-<id>.scope` paths under the user's slice
tree and opens `cgroup.freeze`, `cgroup.kill`, `memory.current`,
`memory.swap.current`, `memory.stat`, and `cpu.stat` once per scope. It skips a scope that already ended without logging an error. It never
touches agent sessions, virtual machines that Cede did not start, or anything
else outside those scopes. When
a job is added and should not be paused, the guard writes `0` to `cgroup.freeze`
first and retries on later ticks if that write fails, so a replacement guard
starts from a known unpaused state. Before answering `removed <id>`, the guard
thaws the job and forgets it. When the owner starts cancel or teardown, it
queues `remove <id>` at once and keeps any `memory_guard` hold active until
`removed <id>` arrives, the guard dies, or stop signaling finishes. Cancel,
teardown, and final receipt collection wait up to 1 s for `removed <id>` off
the owner thread, end the wait at once if the guard is dead, and thaw the scope
again after the wait. If the guard stalls for over 1 s right before writing
`cgroup.kill` and resumes during cancellation, it may still stop that cancelling
job without its 2 s cleanup grace, because Cede keeps a slow guard alive rather
than dropping protection when memory is tightest. If `removed <id>` does not
arrive within 1 s, the service queues one notice with the job ID for a
background stderr writer and drops notices when that queue is full, so a full
stderr pipe never blocks the service or changes fd 2 flags. When `removed <id>`
times out or
the guard dies without confirming removal, the saved receipt leaves out the
`guard` field rather than claiming `stopped: false`. Final receipt collection
decides `owner_cancel` from whether cancel was already requested when the
command was reaped, so a cancel arriving during the `removed` wait never marks
an already exited command as cancelled.

Every 100 ms on Linux `CLOCK_BOOTTIME`, the guard reads the `full` `total`
counter from an already open `/proc/pressure/memory` file, the same counter of the
work group around the jobs, and `MemTotal` and `MemAvailable` from an already open
`/proc/meminfo` file, then runs the pure state machine in `src/guard.rs`. If
`/proc/meminfo` cannot be opened, read, or parsed, the guard treats memory as below
reserve so protection never weakens. If the gap since the previous sample is more
than 1.5 s, the guard computes the stall share over the whole gap and restarts
the 1 s window for later normal ticks. A high late reading pauses all jobs but
virtual machines at once, because the guard itself was held up. One late reading alone never stops
a job, and a second high late reading in a row may stop one once 3 s have passed. A calm late reading starts
the calm timer from now. After system sleep, the stall share over the gap is
close to zero, so nothing is paused or stopped. A filling window stays distinct
from a failed read. After 1 s of continuous failed reads, the guard thaws every
paused job and reports that it cannot act in `status` and `doctor`. If jobs are
paused and there has been no usable stall percentage for 5 s for any reason,
the guard thaws every paused job. When readings return, it clears that warning
and guards again. The guard checks every freeze, thaw, and kill write. A failed
freeze leaves the job unpaused and ineligible to be stopped. A failed thaw
keeps the job paused, retries on every tick, and sends `resumed` only after a
thaw write succeeds.

- Line: the guard keeps the jobs in a line. A new job joins at the end, or right behind
  the job it runs in and that job's other children. The first job is paused last and
  resumes first. If all jobs paused and resumed together, they would stall together again
  each time, and none of them would get far.
- Pause: the guard pauses at 20% in all cases, using two windows. When
  `MemAvailable` is below Cede's 15% host reserve or cannot be read, the stall over the
  last 1 s counts. When
  `MemAvailable` is at or above that 15% reserve, the guard measures the same
  20% threshold over the last 5 s, and uses the stall of the work group if that is lower
  than that of the PC. So a program at its own memory limit pauses nothing. A paused job
  cannot stall, so jobs do not wait for such a program either. Only another try can show
  whether a job still stalls, and each try soon after the last comes later (see "Resume").
  For up to 1 s after the first job of a group, the guard does not know its stall yet and
  changes nothing, unless a late reading shows that the guard itself was held up. If it
  cannot read the stall of the group, that of the PC counts. The same goes while jobs are
  in two groups, as after `cede serve` moved to another slice. A short 1 s refault burst
  from Cede jobs averages below 20% over 5 s. A sustained 20% or higher stall still pauses
  within 5 s, and a 100% stall reaches 20% of the 5 s window in about 1 s.
  Memory counts as short until every reading of the last second was at or above the
  reserve, so a value that goes back and forth does not change the rule each time.
  Before 5 s of history exist after startup or a late gap, the guard spreads
  observed stall over 5 s so a 100% stall still pauses in 1 s while a short
  burst stays quiet. A late reading itself uses the stall share over the whole
  gap for both windows, so a guard that is held up still pauses jobs. While any
  job is paused, the service holds new starts
  with `hold.kind` set to `memory_guard`. A job that finishes launching while
  others are already paused is frozen at once when registered. While memory is
  short, the shared 3 s stop timer starts once at least one job is paused and
  either the high-stall path has no remaining non-VM job it can pause or the
  full-swap stop path is active (see "Stop"). Virtual machines do not count
  here, and below.
- Idle jobs: a job is idle when it uses less than 2% of one processor for 5 s. A development
  server that waits for a request is one, and so is a job that waits for another job it
  started. The guard only looks at time without a memory stall, because a job that waits for
  its memory uses little processor time too. The job works again as soon as it has used more
  than that. Other jobs do not wait for an idle one, and it does not pause before them.
- Which jobs pause: the last ones in line that hold up to half of the memory of all jobs
  that work, in RAM and swap. That is at least one job, but never the first one that works.
  A job that has just ended leaves its turn to the one before it.
  If the stall is still there after another whole window, the guard pauses more jobs in the
  same way. The last job that works goes on until the stall over 5 s is at 20% too, and for
  at least 5 s after the last pause or resume, because no work gets done once it is paused.
  Idle jobs pause together with it. After a late reading, the guard pauses all jobs at once.
  Virtual machines do not count here. They have their own rule below.
- Stop: the guard stops a job only while memory is short in this sense, including the
  1 s recovery hold after `MemAvailable` rises back to the reserve. With memory to
  spare, a stall is a reason to pause jobs, but not to lose the work of one. While
  memory is short, one shared 3 s stop timer runs under two paths. On the high-stall
  path, the 1 s stall reading is 20% or more, at least one job is paused, and no
  remaining non-VM job can be paused. That happens once every non-VM job is paused, or
  when freezing a remaining non-VM job fails after its 5 s turn if it is still working
  or after a late reading. On the full-swap stop path, swap exists (`SwapTotal > 0`),
  free swap is at or below one fifth of total swap, every non-VM job is paused, and at
  least one eligible stop victim remains, because pausing freed nothing. In that state,
  the guard keeps the shared 3 s stop timer running even if the stall reading drops, and
  does not resume paused jobs into the same shortage. When the shared timer reaches 3 s,
  the guard picks the newest eligible paused job holding at least 64 MiB. Swapless hosts
  (`SwapTotal == 0`), partial pauses where another non-VM job still runs, and states
  where no eligible stop victim remains do not enter the full-swap stop path and follow
  the normal calm and middle-pressure recovery rules instead. A non-VM job whose freeze
  failed counts as still running here. Because both paths share one timer, the high-stall path can
  proceed after a failed freeze, and a recovery under 1 s does not clear the low-memory
  state, `guard.stopped` records that the guard sent `cgroup.kill` under that state. It
  does not prove that every non-VM job was paused or that `MemAvailable` was below the
  reserve on the stop tick. It also does not prove that 1 s stalls stayed at 20% or more
  for 3 s on their own. Jobs that hold a tenth of the RAM of all eligible
  victims come first, because stopping a job whose memory is in swap frees little. The
  guard writes `cgroup.kill` first and sends `stopped <id>` only if that write succeeds,
  repeating every 3 s while the high-stall stop condition or the full-swap stop path
  stays active. It never stops a job that was not paused first, never stops a
  job under 64 MiB, never stops a parent job before its tracked children, never stops an
  adopted job with unknown parentage, and never stops a virtual machine. Order of `add`
  sets age.
- Virtual machines: a job started with `--vm` has its turn when the stall that pauses
  jobs is still there 3 s after the last other step, and the guard has no other job to
  stop. A step is a pause, a stop, or a paused job that left and gave its memory back. A
  failed reading starts the wait again. With only virtual machines, the guard pauses them
  at once, but still 3 s after such a step. It never stops one, and thaws them before all
  other jobs. A parent job is not stopped
  while its virtual machine runs. The receipt keeps the mark (`vm`), so it survives a
  restart of the service.
- Resume: while either the active pause window or the 1 s reading stays at 20%
  or more, or while the full-swap stop path is active, the guard keeps resume
  timers cleared so a 1 s dip between bursts cannot resume a job paused by the
  5 s window early and calm stalls cannot interrupt a pending full-swap stop.
  Once the larger of the 1 s reading and the active pause window stays below 5%
  for 3 s, or the current relapse backoff if longer, and the full-swap stop path
  is not active, the guard thaws the next paused job.
  While it stays below 5%, the guard thaws again every 2 s and doubles the
  batch to 2, 4, 8, and so on. With normal 100 ms readings, that resumes 10
  paused jobs in at most 18 s once calm, however many relapses came before,
  as long as their memory fits available room and the full-swap stop path is
  not active.
  If that reading stays between 5% and 20% for 6 s, or the current relapse
  backoff if longer, and the full-swap stop path is not active, the guard thaws
  the next paused job anyway. With normal 100 ms readings, after relapses that
  waits at most 12 s per job, or 120 s in the worst case for 10 jobs, again as
  long as their memory fits available room and the full-swap stop path is not
  active. Late readings, swapped memory that exceeds available room, or an
  active full-swap stop path can lengthen or replace either recovery bound.
  A calm tick also honors that elapsed below-20% timer so brief blips above 5%
  cannot delay a due thaw.
- Which job resumes next: virtual machines always resume before non-VM jobs.
  For non-VM jobs, the guard computes available room as `MemAvailable` minus
  half of the reserve, minus the swapped memory of any working non-VM jobs.
  Each paused job's memory in swap must fit into that room, because that
  swapped memory could return to RAM. What a job has already read back into RAM
  does not count, although Linux often keeps a copy of it in swap. When another
  non-VM job works, a paused job that has waited at least 2 minutes moves to
  the front of the line and resumes first even if it does not fit, at most once
  every 2 minutes. Otherwise the first paused job in line that fits resumes.
  When no non-VM job works, the first paused job in line that fits resumes
  first. If none fits and memory is no longer short after 1 s of readings at or
  above the 15% reserve, the first paused job in line resumes immediately. If
  none fits while memory is still short and the full-swap stop path is inactive,
  for example
  when swap is above the floor or no eligible stop victim remains, the
  longest-paused job moves to the front of the line and resumes once it has
  waited 2 minutes, at most once every 2 minutes, so no job stays frozen
  indefinitely.
- Memory of paused jobs: when `MemAvailable` is below the reserve, the service moves the
  memory of paused jobs to swap, the newest job first, until a quarter of RAM is available.
  Otherwise the jobs that run on would have to push that memory out themselves and stall
  meanwhile, and Linux would take memory from agent sessions as well. The service writes to
  `memory.reclaim` in the scope of a job and asks for 16 MiB at a time. Before each step it
  reads `cgroup.events`, so it leaves a job alone once that has resumed. One step takes a
  few milliseconds, but on a slow disk it can take 10 s or more, because Linux writes much
  of the job's memory at once. So the guard does not do this itself. The service stops when
  only a fifth of swap is left. A virtual machine resumes first, so it keeps its memory. A
  job with `--limit-mib` has no swap and keeps its memory too. File cache stays, but older
  kernels take a little of it. Still older ones cannot do this, and nothing moves.
- Relapse backoff: a pause within 10 s of a thaw never stops a job straight
  away. Instead, each relapse doubles the calm wait before the next thaw from
  3 s to 6 s and up to 12 s. Once no job has been paused for 60 s, the calm
  wait resets to 3 s.

To avoid leaving any job frozen, the guard runs in its own process group and
handles `SIGINT`, `SIGHUP`, and `SIGTERM` by thawing every tracked job and
exiting. It also thaws every tracked job when stdin closes or before exiting on
error. The service keeps tracking a stopped job until teardown removes it. If
the guard dies, the service immediately thaws all tracked job scopes, including
stopped jobs awaiting teardown, and restarts the guard at most 5 times in 60 s,
re-adding active jobs in their original add order. After 5 restarts in a
minute, the service carries on without the guard and says so. On startup,
`cede serve` thaws every scope it adopts and adds an adopted job to the guard
as pause only when its receipt records `service: true`, never a direct
`cede run`.

Waiting clients receive one stderr line on pause and one on resume while
keeping command stdout intact. A job stopped by the guard exits 137 with a
plain stderr notice. Schema 3 receipts record guard activity in the optional
`guard` field (`stopped`, `pause_count`, and `pause_total_ms`) without adding a
value to `termination.cause`, so older builds still read receipts written after
a guard stop. Service receipts also record optional `service: true` so startup
adoption distinguishes service jobs from direct runs. `status`, `inspect`, and
`explain` show a live paused job via an optional `paused` field without adding
a new workload state.

## Whole-host memory view

On Linux, `cede status` prints a read-only whole-host memory block after Cede's
workloads and adds raw byte counts under `host_memory` in `status --json`. The
CLI collects this view itself under a 200 ms cap so it works whether `cede serve`
is running, stopped, or unreachable. Collecting on the client leaves the Unix
socket protocol and 2 MiB reply cap unchanged and stops a slow read from
blocking `status`. The same reading names the biggest holders of memory when a
request waits, or is refused, because the host has too little memory. The job's
own connection thread takes it after it has reported the wait, so no other job is
held up. A direct run takes it after it has released its lock. A group counts with
its RAM only, because its swap can include files in `/tmp`, which have their own
entry. Cede prints the names and does not save them in the receipt. It prints
nothing when a reading is missing, because that could be the biggest holder. Offline `status` on macOS and Windows omits `host_memory`.

The collector reads `/proc/meminfo`, `/proc/swaps`, active `/dev/zram*`
`mm_stat`, `/proc/self/mountinfo` with deduplicated `statvfs` on `tmpfs`, and
`/sys/fs/cgroup`. It opens each file with `O_NOFOLLOW` so final-component
symlinks are not followed, while parent directory symlinks in sysfs such as
`/sys/block/zram0` are traversed. For ordinary groups it never reads
`/proc/<pid>` or hard-codes tool names. Under `/machine.slice/`, it reads
`/proc/<pid>/cmdline` for `machine-qemu*.scope` processes only for the QEMU `-m`
size and discards every other argument. It rolls groups up by service or scope,
stops at unit level under `/machine.slice/`, and escapes control characters. For groups with child memory
groups, it reads both the parent's counters and the children so parent-only
memory and swap appear under the parent. `cede_jobs` counts Cede-created scopes
for service jobs and scoped `--limit-mib` runs; direct runs without
`--limit-mib` stay in the group they run in. Any total with an unreadable or
missing part is `null` in JSON and printed as "at least" or "unknown" in text,
never `0`. Compressed swap totals stay `null` when `Zswap` or `Zswapped` is
absent from `/proc/meminfo`. RAM buckets (`anon`, `Shmem`, zram
`mem_used_total` and `Zswap`) are disjoint, and the rest is
`unaccounted_bytes`. Cgroup v2 `memory.swap.current` includes swapped `tmpfs`
and shared pages owned by live processes in that group, so those bytes appear in
both `swap_including_files_bytes` and `files_in_memory.tmpfs_used_bytes`. Text
output never adds those two numbers together. Cede reports swap outside the
shown groups under `outside_groups_bytes` without claiming a cause.

## What Cede does not decide

Cede schedules work on one host. It does not choose a model, provider or
subscription, and it does not read their credentials or allowances. A caller
such as OAP can make that choice before it asks Cede to run the work. Callers can
request different limits. Each launch must keep every visible ancestor with a
finite `memory.max` or `memory.high`, with limits at least as strict. Otherwise
Cede refuses it.

## Other operating systems

Windows Job Objects limit committed memory, which differs from resident memory.
On macOS, scheduling priority does not guarantee a limit on a whole process
tree. Reject unsupported requirements rather than offering weaker controls
without the user's consent.
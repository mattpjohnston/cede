# Roadmap

Many agents should be able to work at once while you keep using the computer.
Cede decides when each piece of work can start, limits what it can use and
records what happened.

[GitHub milestones](https://github.com/mattpjohnston/cede/milestones) track the work. Each milestone has a
test. A plan does not imply platform support.

| Milestone | Status | What to check |
| --- | --- | --- |
| [M0. Foundations](https://github.com/mattpjohnston/cede/milestone/1) | Implemented on Linux | Tell which command ran when both attempts returned 75. |
| [M1. Trust one workload](https://github.com/mattpjohnston/cede/milestone/2) | Implemented on Linux; quiet-machine sample pending in [#7](https://github.com/mattpjohnston/cede/issues/7) | Reconnect while the command runs. Inspect its limits and cancel the right workload. |
| [M2. Share one machine](https://github.com/mattpjohnston/cede/milestone/3) | Memory reservations, throttle checks, a bounded wait queue, pressure and pause holds, and requests from any session implemented on Linux; separate limits for sessions, builds and virtual machines and script migration pending | Queue work when the host is busy. Let every session progress without counting the same memory twice. |
| [M3. Protect the desktop](https://github.com/mattpjohnston/cede/milestone/4) | Measurement script implemented; policy comparison pending | Compare completed work and interactive delay before and after a policy change. |
| [M4. Retire agentjob](https://github.com/mattpjohnston/cede/milestone/8) | Planned in [#29](https://github.com/mattpjohnston/cede/issues/29) | Run the same jobs without `agentjob` and lose no function that someone still uses. |
| [M5. Check native controls](https://github.com/mattpjohnston/cede/milestone/5) | Offline receipt scanning implemented; native enforcement pending | Test the limits Windows and macOS can enforce. |
| [M6. Desktop and terminal](https://github.com/mattpjohnston/cede/milestone/6) | CLI views and recent discovery implemented; live TUI and desktop pending | Find the same request and permitted actions in either view. |
| [M7. Optional integrations](https://github.com/mattpjohnston/cede/milestone/7) | Standalone boundary enforced; integrations pending | Run without OAP or Baro. Connecting either product must not grant new permissions. |

Finish M2, M3 and M4 on Linux before starting M5 or M6. Installers, signing and the
desktop app wait until then.

## M2. Share one machine

M2 replaces `bg-compute`, the local script that starts background work in a
shared systemd slice. It also replaces the separate capacity checks in the
website test runner and the review panel scripts.

In the eight days to 23 December 2026, `systemd-oomd` killed 22 workloads in
that slice. The slice starts to throttle at 8 GiB and has a hard limit of
18 GiB. Its peak was 8.8 GiB. The throttle may have caused the pressure that
led to the kills.

Build these parts in order:

1. **Count the throttle** ([#23](https://github.com/mattpjohnston/cede/issues/23)). Done. Cede checks `memory.high` as well as
   `memory.max` before admitting work.
2. **Accept work from any session** ([#24](https://github.com/mattpjohnston/cede/issues/24)). Done. One service takes requests from
   other terminals and jobs. It runs each command where every memory limit on
   the caller's ancestors still applies, or refuses it. The command gets the
   caller's environment, which Cede never saves.
3. **Count memory once** ([#40](https://github.com/mattpjohnston/cede/issues/40), [#41](https://github.com/mattpjohnston/cede/issues/41)). Done. Clean, inactive file cache no
   longer counts as used memory. Cede holds back only the part of a reservation
   that a running job has not used.
4. **Stop the whole job** ([#46](https://github.com/mattpjohnston/cede/issues/46)). Cancelling a job stops every process it started. Its
   memory stays reserved until they have gone.
5. **Limit everything agents use** ([#25](https://github.com/mattpjohnston/cede/issues/25)). This is the main part of M2. Cede sets
   separate limits for agent sessions, builds and virtual machines, and keeps
   memory back for the desktop and SSH. It also limits process counts and disk
   priority. The owner turns this on with one command and can undo it. A build
   should stop before an unrelated session does. On 25 December, sessions and a
   virtual machine had no limit when the computer ran out of memory. Checking
   only the work sent to Cede would not have prevented that.
6. **Keep the service available** ([#27](https://github.com/mattpjohnston/cede/issues/27)). Start it at login. After a crash, find any
   workload that survived and count what it uses before accepting new work.
   Refuse work when that is unknown, and show the owner how to resolve it.
   Never replay a command.
7. **Accept more requests** ([#42](https://github.com/mattpjohnston/cede/issues/42)). Done. Running and waiting
   have separate bounds: 16 running by default (`--max-running`, 1 to 64) and up
   to 64 waiting.
8. **Wait for capacity** ([#8](https://github.com/mattpjohnston/cede/issues/8), [#36](https://github.com/mattpjohnston/cede/issues/36)). Done. The queue, pressure holds, and pause control are implemented.
9. **Name a pressure kill** ([#26](https://github.com/mattpjohnston/cede/issues/26)). Record it only when the host reports it, so an
   agent does not repeat the same command without a change.
10. **Move the scripts** ([#28](https://github.com/mattpjohnston/cede/issues/28)). Keep low CPU and disk priority, private scratch space
    on disk, thread caps, shared compiler slots and the refusal to run without
    limits. Delete the old capacity checks once their callers have moved.

### Wait for capacity

With `--service --wait 10s`, Cede queues a request that could fit later. Up to
64 requests can wait separately from running jobs (default 16, set with
`cede serve --max-running`), and a request that would wait past 64 is refused
immediately.
Without a wait, Cede decides immediately. It checks the limits again before starting
queued work. If a tighter limit makes the request impossible, Cede defers it
without waiting for the deadline.

A caller can reconnect with the request ID to check the wait reason, deadline
and cancellation permission. The request survives a client disconnect.
Cancelled and expired requests never start. Cede holds back the memory each
running job asked for until the job uses it.

Cede holds new work while disk or memory pressure is high, while free disk
space is below a set floor, or while paused with `cede pause`. Running work
carries on until the pressure falls or the owner runs `cede resume`.

Still to build: use CPU priority instead of a CPU admission check.

Cede lets one later request that fits pass a waiting request. A child job whose
parent has already reserved its memory can also pass, and does not count
towards that limit. Test this rule against the December workload. `agentjob` once held a review for 32
minutes, first behind another review and then for memory. Set a maximum wait
before the test, and require large and small requests to start within it.

## M3. Protect the desktop

Use the [concurrent build case](https://github.com/mattpjohnston/cede/issues/18) to compare queue policies.
Replay a bounded version of the December workload. Require no pressure kills,
finished work and interactive delay within a limit set before the test. Report
how long each session waits. Before Cede adjusts limits on its own, compare its
decisions with a fixed policy on the same workload.

## M4. Retire agentjob

`agentjob` is a local script that starts coding agents. It mixes host capacity
with work that belongs elsewhere. Give each function one owner:

| Function | Owner |
| --- | --- |
| Admission, queue, host limits, run time limits, stopping new launches and cancelling workloads | Cede |
| Interactive agent sessions, worktrees, directory snapshots, permission prompts, follow-up messages and session cleanup | `rex-agents` |
| Allowance readings for each subscription | Pace |
| Choice of model and subscription, runner readiness, brief checks and prompts, roles, review rounds, completion notices and evidence | OAP |

Start `rex-agents` workers through Cede. Run the old and new paths side by
side, then remove the script. Record each function you decide to drop. Check
the state disk in the tool that stores the job state. Drop the model call that
`agentjob` makes to refresh a missing Claude allowance, unless OAP needs it.
OAP plans to build role routing first. If `agentjob` must go sooner, decide which
tool maintains the role table until then.

`agentjob` began as a way for a remote agent to use this PC as its workspace.
Keep that. An agent on another machine must be able to submit a command, read
its status, cancel it and tell a busy PC from a failed command. Test this over
SSH, including a dropped connection. `rex-agents` does the same for whole agent
sessions.

The exit code alone is not enough. When there is a receipt, callers must read
`outcome.kind`. Then check `outcome.reason` for queued or deferred requests,
`outcome.code` for commands that exited, and `wait.resolution` when present. An
expired wait can have the same reason as an immediate refusal. Some refusals
have no receipt, so handle those separately. Cede returns 75 for a capacity deferral
or an expired wait, and a command can also run and exit 75. If Cede aborts a
wait because it cannot verify capacity, it returns 1 and records `aborted`.
`agentjob` uses its own codes for refusals and timeouts. List each one and its
replacement before moving a caller.

Test work that starts containers. Docker can place them outside the caller's
cgroup. Cede must verify the container's limit or say that it is not covered.

## M5. Check native controls

Agents need real systems to test on. Use a Windows 11 and a Linux virtual machine
on the Linux workstation, and a macOS virtual machine on a Mac. Cede limits what
the first two can use, but it does not create or manage virtual machines. Test Linux on
Omarchy as well as Fedora before claiming support for it.

## M7. Optional integrations

In [#12](https://github.com/mattpjohnston/cede/issues/12), let a caller attach its own run ID to a request and
ask whether the work could start now. The answer describes one moment. It does
not reserve capacity or grant permission. Cede decides again at launch.

## Out of scope

Cede does not choose a model, provider or subscription. It does not read
provider credentials or allowances. OAP plans to make that choice, with readings
from Pace when it is installed, before it asks Cede to run the work.

## Later ideas

Start work inside a virtual machine or a separate account when the owner wants
to keep agents away from their files. Cede would limit what that machine or
account can use. This is not planned yet, and Cede is not a sandbox.

After M3, test whether memory peaks from past runs give better estimates than
the caller does. Group runs by a label the caller supplies, because receipts do
not contain command arguments. Compare the result with a fixed estimate on runs
the model has not seen. A wrong estimate must not weaken an enforced limit.
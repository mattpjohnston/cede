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
| [M2. Share one machine](https://github.com/mattpjohnston/cede/milestone/3) | Reservations, the wait queue, holds, the guard, virtual machine jobs and the view of the whole computer implemented on Linux; the replay of a real freeze, one limit over all agent work, install commands, the last callers and learned memory needs pending | Fill the memory with agents, a virtual machine and temporary files. The computer still responds. |
| [M3. Protect the desktop](https://github.com/mattpjohnston/cede/milestone/4) | Measurement script implemented; policy comparison pending | Compare completed work and interactive delay before and after a policy change. |
| [M4. Retire agentjob](https://github.com/mattpjohnston/cede/milestone/8) | Planned in [#29](https://github.com/mattpjohnston/cede/issues/29) | Run the same jobs without `agentjob` and lose no function that someone still uses. |
| [M5. Check native controls](https://github.com/mattpjohnston/cede/milestone/5) | Offline receipt scanning implemented; native enforcement pending | Test the limits Windows and macOS can enforce. |
| [M6. Desktop and terminal](https://github.com/mattpjohnston/cede/milestone/6) | CLI views and recent discovery implemented; live TUI and desktop pending | Find the same request and permitted actions in either view. |
| [M7. Optional integrations](https://github.com/mattpjohnston/cede/milestone/7) | Standalone boundary enforced; integrations pending | Run without OAP or Baro. Connecting either product must not grant new permissions. |

Finish M2, M3 and M4 on Linux before starting M5 or M6. Installers, signing and the
desktop app wait until then.

## M2. Share one machine

The computer must stay usable whatever runs on it, whether or not the work came
through Cede.

A Linux workstation with 32 GiB of memory showed why. It froze on 25 and
27 December 2026. Both times, agent sessions, virtual machines and files in
`/tmp` held most of the memory. Builds held little of it. On 27 December an agent
started an 8 GiB virtual machine when 10.9 GiB was available and swap was full.
The computer stopped responding for seven and a half minutes. Separate limits
for builds and sessions might not have prevented it.

Cede needs three ideas:

- A **group** is anything that holds memory for a while, with its child
  processes: a job, an agent session or a virtual machine.
- The **budget** covers the whole computer. It counts every group, files held in
  memory and the memory that compressed swap really uses.
- The **guard** watches for a stall and acts within seconds.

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
4. **Stop the whole job** ([#46](https://github.com/mattpjohnston/cede/issues/46)). Done. Cancelling a job stops every process it started. Its
   memory stays reserved until they have gone.
5. **Guard the computer and budget all of it** ([#25](https://github.com/mattpjohnston/cede/issues/25)). This is the main part of M2.
   - Done. The guard pauses running jobs when the computer stalls. It stops one only if
     pausing does not help and memory is short. It only acts on jobs, so it never pauses
     or stops an agent session that runs outside Cede.
   - Done. `status` shows the largest groups and what they hold, including agent sessions
     and other work that never came through Cede.
   - Done. A virtual machine started with `cede run --service --vm` starts only if it
     fits, and can queue with `--wait`. Its memory stays counted until it stops. The
     guard pauses it last and never stops it. Cede also counts the full size of a QEMU
     machine that the system libvirt runs.
   - Done for jobs. If `/tmp` is in memory and the caller set no `TMPDIR`, a job gets
     `TMPDIR=/var/tmp`. Cede cannot do that for an agent session.
   - Next. Replay the freeze of 27 December in a virtual machine, and fix what it shows.
   - Then. One limit over all agent work acts as a backstop. The owner turns it on with
     one command and can undo it.
   - Later. Cede learns what each kind of job needs from past runs
     ([#128](https://github.com/mattpjohnston/cede/issues/128)). A recorder collects a week of real
     jobs until 7 January 2027. A caller may still state a figure. Group runs by their
     label, because receipts do not contain command arguments. A wrong estimate must not
     weaken a limit.
6. **Keep the service available** ([#27](https://github.com/mattpjohnston/cede/issues/27)). Done except for two
   commands that install and remove the systemd user service without root. After a
   crash, Cede finds any workload that survived and counts it before it accepts new
   work. It refuses work when that is unknown, and shows the owner how to resolve it.
   It never replays a command.
7. **Accept more requests** ([#42](https://github.com/mattpjohnston/cede/issues/42)). Done. Running and waiting
   have separate bounds: 16 running by default (`--max-running`, 1 to 64) and up
   to 64 waiting.
8. **Wait for capacity** ([#8](https://github.com/mattpjohnston/cede/issues/8), [#36](https://github.com/mattpjohnston/cede/issues/36)). Done. The queue, pressure holds, and pause control are implemented.
9. **Name a pressure kill** ([#26](https://github.com/mattpjohnston/cede/issues/26)). Done. Cede records it only when the host reports it, so an
   agent does not repeat the same command without a change.
10. **Send existing work through Cede** ([#28](https://github.com/mattpjohnston/cede/issues/28)). The guard can only pause jobs that
    Cede started. `bg-compute` has sent its jobs to Cede since 28 December, and links now
    send the heavy commands of agents ([#136](https://github.com/mattpjohnston/cede/issues/136)). A website test runner and the
    scripts that start panels of agents are left. Keep private scratch space on disk,
    shared compiler slots and the refusal to run without limits. Do not copy thread caps
    or low priority. Jobs get normal CPU and disk priority
    ([#95](https://github.com/mattpjohnston/cede/issues/95)). Delete the old capacity checks once their callers have moved.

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

Jobs get normal CPU and disk priority, and Cede has no CPU admission check. Still to
test: whether a lower weight for the whole job group keeps agent sessions quick
without slowing builds much ([#98](https://github.com/mattpjohnston/cede/issues/98)).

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
with work that belongs elsewhere. It does not define what Cede should do. Move
its callers when Cede is the better choice for them. Give each function one
owner:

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

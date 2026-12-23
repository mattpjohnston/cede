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
| [M2. Share one machine](https://github.com/mattpjohnston/cede/milestone/3) | Memory reservations implemented; queue and shared service pending | Queue work when the host is busy. Let every session progress without counting the same memory twice. |
| [M3. Protect the desktop](https://github.com/mattpjohnston/cede/milestone/4) | Measurement script implemented; policy comparison pending | Compare completed work and interactive delay before and after a policy change. |
| [M4. Retire agentjob](https://github.com/mattpjohnston/cede/milestone/8) | Planned in [#29](https://github.com/mattpjohnston/cede/issues/29) | Run the same jobs without `agentjob` and lose no function that someone still uses. |
| [M5. Check native controls](https://github.com/mattpjohnston/cede/milestone/5) | Offline receipt scanning implemented; native enforcement pending | Test the limits Windows and macOS can enforce. |
| [M6. Desktop and terminal](https://github.com/mattpjohnston/cede/milestone/6) | CLI views and recent discovery implemented; live TUI and desktop pending | Find the same request and permitted actions in either view. |
| [M7. Optional integrations](https://github.com/mattpjohnston/cede/milestone/7) | Standalone boundary enforced; integrations pending | Run without OAP or Baro. Connecting either product must not grant new permissions. |

Finish M2, M3 and M4 on Linux before starting M5 or M6.

## M2. Share one machine

M2 replaces `bg-compute`, the local script that starts background work in a
shared systemd slice. It also replaces the separate capacity checks in the
website test runner and the review panel scripts.

In the eight days to 23 December 2026, `systemd-oomd` killed 22 workloads in
that slice. The slice starts to throttle at 8 GiB and has a hard limit of
18 GiB. Its peak was 8.8 GiB. The throttle may have caused the pressure that
led to the kills.

Build these parts in order:

1. **Count the throttle** ([#23](https://github.com/mattpjohnston/cede/issues/23)). Check `memory.high` as well as `memory.max` before
   admitting work. Use the December case as the failing example.
2. **Accept work from any session** ([#24](https://github.com/mattpjohnston/cede/issues/24)). Let one service take requests from other
   terminals and jobs. Place each command in a verified pool that keeps every
   limit on the caller's ancestors, or refuse it. Use the caller's environment
   and never save it.
3. **Separate agents from their builds** ([#25](https://github.com/mattpjohnston/cede/issues/25)). Give agent sessions and the commands
   they start different limits. A build should stop before an unrelated agent
   session does.
4. **Wait for capacity.** See [#8](https://github.com/mattpjohnston/cede/issues/8) and the section below.
5. **Name a pressure kill** ([#26](https://github.com/mattpjohnston/cede/issues/26)). Record it only when the host reports it, so an
   agent does not repeat the same command without a change.
6. **Keep the service available** ([#27](https://github.com/mattpjohnston/cede/issues/27)). Start it at login. After a crash, find any
   workload that survived and count what it uses before accepting new work.
   Refuse work when that is unknown, and show the owner how to resolve it.
   Never replay a command.
7. **Move the scripts** ([#28](https://github.com/mattpjohnston/cede/issues/28)). Keep low CPU and disk priority, private scratch space
   on disk, thread caps, shared compiler slots and the refusal to run without
   limits. Delete the old capacity checks once their callers have moved.

### Wait for capacity

Let callers choose a deadline or ask for an immediate decision. When two builds
fit separately but only one fits at a time, queue the second. As soon as
capacity returns, recheck the limits and start it once without asking the agent
to resubmit. Refuse requests the host cannot enforce.

Hold new work while disk or memory pressure is high, or while free disk space
is below a set floor. Count jobs that have started but not yet reached their
expected memory use. Use CPU priority instead of a CPU admission check. Let the
owner stop new launches without stopping running work.

Reconnect from another terminal and use the same request ID to see why the
build is waiting, when the wait expires and who can cancel it. The original
client does not need to stay open. Cancel or let the deadline pass, then free
capacity. Verify the build never starts.

Do not rely on arrival order alone. In December, `agentjob` held one review for
32 minutes, first behind another review and then for memory. Set a maximum wait
before the test. Mix large and small requests and require both sizes to start
within it.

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
OAP plans role routing for its M11. If `agentjob` must go sooner, decide which
tool maintains the role table until then.

Callers must read Cede's `outcome.kind` and reason, not the exit code alone.
Cede returns 75 when it defers work, and also when a command runs and exits 75.
`agentjob` uses its own codes for refusals and timeouts. List each one and its
replacement before moving a caller.

Test work that starts containers. Docker can place them outside the caller's
cgroup. Cede must verify the container's limit or say that it is not covered.

## M7. Optional integrations

In [#12](https://github.com/mattpjohnston/cede/issues/12), let a caller attach its own run ID to a request and
ask whether the work could start now. The answer describes one moment. It does
not reserve capacity or grant permission. Cede decides again at launch.

## Out of scope

Cede does not choose a model, provider or subscription. It does not read
provider credentials or allowances. OAP plans to make that choice, with readings
from Pace when it is installed, before it asks Cede to run the work.

## Later experiment

After M3, test whether memory peaks from past runs give better estimates than
the caller does. Group runs by a label the caller supplies, because receipts do
not contain command arguments. Compare the result with a fixed estimate on runs
the model has not seen. A wrong estimate must not weaken an enforced limit.

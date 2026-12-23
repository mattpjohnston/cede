# Roadmap

[GitHub milestones](https://github.com/mattpjohnston/cede/milestones) track the
work. Each milestone has a test. A plan does not imply platform support.

| Milestone | Status | What to check |
| --- | --- | --- |
| [M0. Foundations](https://github.com/mattpjohnston/cede/milestone/1) | Implemented on Linux | Tell which command ran when both attempts returned 75. |
| [M1. Trust one workload](https://github.com/mattpjohnston/cede/milestone/2) | Implemented on Linux | Reconnect while the command runs. Inspect its limits and cancel the right workload. |
| [M2. Share one machine](https://github.com/mattpjohnston/cede/milestone/3) | Implemented on Linux (bounded wait queue and reservations); pressure floors and pause/resume pending | Queue work when the host is busy. Let both sessions progress without counting the same memory twice. |
| [M3. Protect the desktop](https://github.com/mattpjohnston/cede/milestone/4) | Measurement script implemented; policy tuning pending | Compare completed work and interactive delay before and after a policy change. |
| [M4. Check native controls](https://github.com/mattpjohnston/cede/milestone/5) | Offline receipt scanning implemented; native enforcement pending | Test the limits Windows and macOS can enforce. |
| [M5. Desktop and terminal](https://github.com/mattpjohnston/cede/milestone/6) | CLI views and recent discovery implemented; live TUI and desktop pending | Find the same request and permitted actions in either view. |
| [M6. Optional integrations](https://github.com/mattpjohnston/cede/milestone/7) | Standalone boundary enforced; integrations pending | Run without OAP or Baro. Connecting either product must not grant new permissions. |

## M2. Wait for capacity

In [#8](https://github.com/mattpjohnston/cede/issues/8), let callers choose
a deadline or ask for an immediate decision. When two builds fit separately
but only one fits at a time, queue the second. As soon as capacity returns,
recheck the limits and start it once without asking the agent to resubmit.
Refuse requests the host cannot enforce.

Reconnect from another terminal and use the same request ID to see why the
build is waiting, when the wait expires and who can cancel it. Cancel or
let the deadline pass, then free capacity. Verify the build never starts.

Use the [concurrent build case](https://github.com/mattpjohnston/cede/issues/18)
to compare queue policies. Measure how long each session waits and how much
work it finishes. Check whether a large request blocks smaller jobs and
whether a stream of small jobs leaves the large one waiting indefinitely.

## Evidence for later milestones

On Linux, `cede serve` collects exits after a client disconnects, queues
bounded waits until capacity returns, and shares workload evidence across
terminals through `status`, `doctor`, `inspect`, and `explain`.
Offline receipt reading and scanning work on Linux, macOS, and Windows. Before
Cede adjusts limits on its own, compare its decisions with a fixed policy on
the same workload. Before claiming enforcement on macOS or Windows, prove the
operating system boundary with real tests.

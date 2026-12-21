# Roadmap

[GitHub milestones](https://github.com/mattpjohnston/cede/milestones) track the
work. Each milestone has a test. A plan does not imply platform support.

| Milestone | Status | What to check |
| --- | --- | --- |
| [M0. Foundations](https://github.com/mattpjohnston/cede/milestone/1) | Implemented on Linux | Tell which command ran when both attempts returned 75. |
| [M1. Trust one workload](https://github.com/mattpjohnston/cede/milestone/2) | Implemented on Linux | Reconnect while the command runs. Inspect its limits and cancel the right workload. |
| [M2. Share one machine](https://github.com/mattpjohnston/cede/milestone/3) | Implemented on Linux | Let both sessions progress without counting the same memory twice. |
| [M3. Protect the desktop](https://github.com/mattpjohnston/cede/milestone/4) | Measurement script implemented; policy tuning pending | Compare completed work and interactive delay before and after a policy change. |
| [M4. Check native controls](https://github.com/mattpjohnston/cede/milestone/5) | Offline receipt scanning implemented; native enforcement pending | Test the limits Windows and macOS can enforce. |
| [M5. Desktop and terminal](https://github.com/mattpjohnston/cede/milestone/6) | CLI views and recent discovery implemented; live TUI and desktop pending | Find the same request and permitted actions in either view. |
| [M6. Optional integrations](https://github.com/mattpjohnston/cede/milestone/7) | Standalone boundary enforced; integrations pending | Run without OAP or Baro. Connecting either product must not grant new permissions. |

On Linux, `cede serve` collects exits after a client disconnects, and `status`,
`doctor`, `inspect`, and `explain` share workload evidence across terminals.
Offline receipt reading and scanning work on Linux, macOS, and Windows. Before
Cede adjusts limits on its own, compare its decisions with a fixed policy on
the same workload. Before claiming enforcement on macOS or Windows, prove the
operating system boundary with real tests.

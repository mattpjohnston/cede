# Roadmap

[GitHub milestones](https://github.com/mattpjohnston/cede/milestones) track the
work. Each milestone has a test. A plan does not imply platform support.

| Milestone | What to check |
| --- | --- |
| [M0. Foundations](https://github.com/mattpjohnston/cede/milestone/1) | Tell which command ran when both attempts returned 75. |
| [M1. Trust one workload](https://github.com/mattpjohnston/cede/milestone/2) | Reconnect while the command runs. Inspect its limits and cancel the right workload. |
| [M2. Share one machine](https://github.com/mattpjohnston/cede/milestone/3) | Let both sessions progress without counting the same memory twice. |
| [M3. Protect the desktop](https://github.com/mattpjohnston/cede/milestone/4) | Compare completed work and interactive delay before and after a policy change. |
| [M4. Check native controls](https://github.com/mattpjohnston/cede/milestone/5) | Test the limits Windows and macOS can enforce. |
| [M5. Desktop and terminal](https://github.com/mattpjohnston/cede/milestone/6) | Find the same request and permitted actions in either view. |
| [M6. Optional integrations](https://github.com/mattpjohnston/cede/milestone/7) | Run without OAP or Baro. Connecting either product must not grant new permissions. |

Before Cede can report results after a disconnect, a service must collect them
when the client goes away. Before Cede adjusts limits on its own, compare its
decisions with a fixed policy on the same workload.

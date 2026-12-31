# Let your agents work without giving up your computer

You leave two agents running on your desktop. One starts a build. The other
starts a browser test. When you connect by SSH, the machine barely responds.
Neither agent knew what the other was about to do.

Cede is the scheduler agents use to run work safely on a computer someone is
using. Many agents can ask at once. Cede decides what can start and what must wait,
and checks the limits each workload runs under. It works the same way whichever agent or model
is asking.

The agents can be on the computer or somewhere else. A remote agent should be able
to send work to your PC, check on it, cancel it, and get a clear answer when the PC
is busy. Here, safe means that the PC stays usable. It does not mean that Cede
hides your files. Work runs with your account's access.

Cede should let background work use idle capacity while you can still type,
open a terminal, and use the desktop. When Cede defers a command, it should
show who requested it, what the machine could spare, and what you can do next.
Closing a terminal or disconnecting a client should not erase the evidence you
need. In a fresh terminal or a future desktop view, you should find the same
workload identity, limits, freshness, and permitted actions.

Measure completed work alongside interactive delay. A policy that refuses
every job fails this test. So does a fast build that locks you out.

Today Cede enforces Linux cgroup v2 memory limits and verified systemd user
scopes, supervises workloads across client disconnects with atomic in-service
reservations, authorises live cancellation, scans saved receipts offline on
Linux, macOS, and Windows, and provides a Linux script to measure
responsiveness under bounded loads. It queues up to 64 waiting requests
separately from running jobs, with a default bound of 16 running jobs set via
`cede serve --max-running`. Any of your terminals or jobs can use the same queue.

Before Cede starts more work, it looks at the free memory of the whole computer, so
everything that holds memory counts. A guard pauses Cede's jobs when the computer
stalls, and stops one only if that is not enough and memory is short. It does not touch
anything else, such as an agent session. Cede can also queue the start of a virtual
machine.

Cede cannot yet protect the computer from work that is never sent to it. If agent
sessions alone fill the memory, it can only hold back new jobs and show what holds the
memory. One limit over all agent work is planned as a backstop that the owner can turn
on. Measure interactive delay before and after each step. Test each operating system
before promising protection there.

## What belongs elsewhere

Cede runs on its own. The connections to other tools are planned, not built.
Each tool keeps one job:

- OAP will choose the agent, model and subscription for a task.
- Pace reports how much of each allowance remains and how old the reading is.
- Cede decides when the work can run on this computer and enforces its limits.
- Baro helps a person investigate why the computer slowed down.
- `rex-agents` opens and resumes interactive agent sessions.

Keep model choice, provider credentials and agent instructions outside Cede.

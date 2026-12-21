# Let your agents work without giving up your computer

You leave two agents running on your desktop. One starts a build. The other
starts a browser test. When you connect by SSH, the machine barely responds.
Neither agent knew what the other was about to do.

Cede should let background work use idle capacity while you can still type,
open a terminal and use the desktop. When Cede delays a command, it should
show who requested it, what the machine could spare and what you can do next.

Measure completed work alongside interactive delay. A policy that refuses
every job fails this test. So does a fast build that locks you out.

Start with one Linux command and a receipt you can read later. Next, supervise
a session after its client disconnects. Test each operating system before
promising a specific limit. Keep agent scheduling and provider credentials
outside Cede.

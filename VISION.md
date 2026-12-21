# Let your agents work without giving up your computer

You leave two agents running on your desktop. One starts a build. The other
starts a browser test. When you connect by SSH, the machine barely responds.
Neither agent knew what the other was about to do.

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
responsiveness under bounded loads. Policy tuning for desktop protection comes
next, after comparing measured interactive delay against a fixed policy. Test
each operating system before promising enforcement there. Cede runs on its own
without Baro or OAP, and keeps agent scheduling and provider credentials
outside Cede.

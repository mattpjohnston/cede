# How Cede decides whether to run a command

## The caller supplies the memory limit

Cede runs the command in its current Linux cgroup. A new systemd scope can
sit beside the caller's scope and lose a stricter limit. Cede refuses to
start if it cannot verify a finite limit in the visible cgroup v2 tree.

The Linux reader checks each visible ancestor. The smallest finite
`memory.max` sets the ceiling. A sibling may use part of the parent's budget,
so Cede also checks `memory.current` at each limit. Cede uses the smallest
remaining allowance or the host's available memory after a 15% reserve,
whichever is lower. The reserve is a starting estimate, not a guarantee.

A file lock lets one foreground caller run per state directory. Competing
requests return immediately. Separate users, different state directories and
children that outlive Cede can consume memory outside this check.

## Record the decision before starting the command

Cede saves a receipt with a random ID. If the request fits, Cede records
`uncollected` before starting the child. Only a result from the operating
system can establish a launch failure, an exit or a signal. A signal alone
does not explain why the child died.

Cede serialises updates to the receipt directory. It writes a private temporary
file, syncs it, renames it and syncs the directory. When space runs out, Cede
removes the oldest completed records first. If every record is unresolved,
Cede refuses the new launch.

When reading or saving a receipt, Cede checks the ID, schema, memory arithmetic
and outcome. A consistent receipt does not prove who wrote it. Schema 1 records
a busy slot as a refusal reason, not as an independent observation.
Schema 2 adds each visible finite limit and its usage, starting with the
innermost group. The lowest limit and the least free memory can come from
different groups. Cede checks both against the saved readings. It can still
read schema 1 without inventing the missing group names.

## What the checks establish

The Rust policy has no OS dependencies. The external test compares its decisions
with an independent sum in wider integers. Z3 checks the arithmetic model for
all nonnegative byte counts and positive requests. That proof covers the model
only. It says nothing about the accuracy of a kernel reading or a race between
processes. Linux tests exercise those boundaries with real commands.

## Before we support reconnect

A local service must own admission, resource reservations and exit collection
before we can promise a result after a client disconnects. It must authenticate
the caller, preserve stricter limits and avoid repeating work on restart.
A guest VM is not a disposable worker.

Windows Job Objects limit committed memory, which differs from resident memory.
On macOS, scheduling priority does not guarantee a limit on a whole process
tree. Reject unsupported requirements rather than offering weaker controls
without the user's consent.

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

A file lock lets one command run per state directory, whether the caller
or the service starts it. Competing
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

## Who collects the exit

On Linux, `cede serve` holds an exclusive owner lock. A client that selects
`--service` sends one request over a private Unix socket. Both processes
check the peer's user ID and cgroup membership. A sibling scope can have a
different memory budget, so this version refuses it. There is no fallback.

The service accepts up to four connections at once. It receives the working
directory, arguments and three file descriptors in one packet of at most
64 KiB. It starts the child and waits for its exit even if the client goes
away. The receipt remains the record of that attempt. An unfinished receipt
does not prove the command is still running.

On restart the service checks stored receipts before it accepts requests.
It refuses to start with an unresolved attempt and never replays a command.
The lock does not reserve bytes across users. Creating new boundaries,
verifying live status and cancelling work are separate tasks.

## Other operating systems

Windows Job Objects limit committed memory, which differs from resident memory.
On macOS, scheduling priority does not guarantee a limit on a whole process
tree. Reject unsupported requirements rather than offering weaker controls
without the user's consent.

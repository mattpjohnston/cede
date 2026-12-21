# Architecture decisions

## Foreground first

Use one Rust binary. The CLI and receipt schema are independent of the Linux
adapter. No always-on service or privileged host changes are needed to exercise
the first contract. The user supplies an existing bounded cgroup v2. Running in
place avoids moving a nested job into a sibling scope with a weaker limit.

Read the visible hierarchy from the leaf up. The tightest numeric memory.max
is the inherited ceiling. The least remaining space across all finite ancestors
can be lower still because siblings consume the same capacity. Compare that
space with host MemAvailable minus a provisional 15% of MemTotal. Take the
smaller value. Unknown containment fails closed. These are point-in-time
readings, not a guarantee about future allocations or latency.

A foreground file lock admits at most one cooperating invocation per state
directory while its supervisor lives. Defer competitors, even if the holder has
not touched its pages. No retry loop. Different state roots, separate services,
detached descendants and other users are outside this coordination boundary.

## Evidence before side effects

Before spawning, persist a private, opaque-ID receipt with an uncollected
outcome. Use a same-directory temporary file, sync it, atomically rename and
sync the directory. Serialize updates and prune completed records first. If
storage is full of uncollected records, refuse the next launch. A refused
request records its own reason without spawning. After a successful spawn,
only a wait result can attest to exit or signal; a signal alone cannot diagnose OOM.
The receipt describes the direct child, not completion of its entire process tree.

## Decisions for M1

Move ownership of admission, reservations and exit collection into a minimal
per-user service **before** promising mid-run reconnect. Authenticate the local
peer, bind each action to a specific workload generation, and preserve application
streams. Keep the service outside disposable workload limits. Reconcile on
restart without relaunching on missing evidence.

Verify the new OS boundary before allowing a workload to execute. A new scope
is not necessarily nested under the caller. Check effective ancestry and reject
unsafe transitions. A runner's permission ceiling can only narrow the grant.
No machine-wide guarantee until supported entry points and external demand have
been tested. Do not treat VMs as disposable workers.

## Portability

Keep requested policy distinct from observed capability for each resource:
enforced, managed, advised or unavailable. Investigate Windows Job Objects
(commit is not resident RAM) and macOS priority and pressure controls separately.
Never silently downgrade a required hard limit.

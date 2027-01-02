# Did the command run?

Answer that question first. A memory refusal means the command never started.
An exit code means it ran. If Cede lost the result, say what remains unknown.
Check the workload before you repeat anything that may have changed files.

Claim only what Cede has seen. A closed connection does not mean that the job
stopped. Match a short ID against live jobs and saved receipts, and list every
match. Ctrl-C must end the client even if nothing reads its terminal.

Keep the command's output on stdout. Write Cede's receipt ID and diagnostics
to stderr. Show the same evidence in text and JSON. Include the host, owner,
time, request, headroom, and limit. Keep non-started workloads distinct as
`deferred` or `launch_failed`, never `completed`. Separate historical
check-time limits from live enforced limits in text, because a saved memory
reading cannot tell you what fits now. Make recent saved receipts discoverable
from a fresh terminal without copying a UUID from stderr first.

## Raw terminal CLI

Respect the user's terminal font and colour scheme. Never rely on colour, ANSI
art, or column position to convey state or permission. Print explicit units
with human-readable MiB or GiB values alongside exact byte counts, and print
relative age alongside exact Unix timestamps. In the whole-host memory block of
`cede status`, use compact GiB, MiB, KiB, or byte units in text and keep exact
byte counts in `status --json` so the block fits within 80 columns. Keep UUIDs,
cgroup paths, and copyable commands plain without ligatures or decorative
punctuation.

## Live views, future GUI, and web pages

When Cede adds a TUI, desktop app, embedded web UI, or product website, mark
stale readings and distinguish queued work from requests that need a new
attempt. Keep focus, selection, and keyboard flow steady during updates, and
respect reduced motion and forced colours.

Respect the user's terminal font and colour scheme in the raw CLI and any
terminal view. Use Geist Sans for controls, prose, and UI typography in any
future GUI, desktop app, embedded web UI, or product website. Bundle and ship
self-hosted Geist Sans and Paper Mono with their OFL licence files inside every
GUI, desktop app, embedded web UI, and product website rather than relying on
local font installation or external CDNs. Set readings in Paper Mono at weight
400 for timestamps and units and weight 500 for primary measurements. Right-align
numeric columns, reserve width for the longest value, keep units attached to
their numbers, use unslashed zero for measurements, and use slashed zero for
mixed identifiers such as UUIDs.

Keep healthy activity neutral and quiet. Reserve amber or coral for exceptions
such as deferred, stale, unknown, cancel pending, or controller failure, and
pair every colour cue with a text label or symbol.

A receipt gives evidence, not permission. Check the caller and the live target
before any action. Show a cancellation as pending until the host confirms it.

# Cede product principles

Cede is a local workload governor for shared workstations. It checks whether a command fits inside an existing Linux cgroup v2 memory budget or a verified systemd user scope. Through `cede serve`, it reserves memory atomically and queues bounded waits. It writes a receipt that remains readable offline in another terminal on Linux, macOS, and Windows.

## Core promise

- Answer "did the command run?" first. Separate `deferred`, `cancelled`, and `launch_failed` from `completed`.
- Keep command output on stdout. Write receipt IDs and diagnostics to stderr.
- Keep policy decisions independent of the operating system and verified with property comparisons.
- Never fall back to an unrestricted launch when a limit or controller is missing or cannot be verified.
- Keep offline receipt scanning (`doctor`, `status`, `inspect`, `explain`) working on Linux, macOS, and Windows.

## Explicit non-goals

- Cede does not choose a model, provider, or subscription.
- Cede does not read provider credentials or allowances.
- Cede does not orchestrate agents or schedule across multiple machines.
- Cede does not reattach terminals or isolate untrusted code.
- Cede does not change host limits or start at login unless the owner turns that on. Neither is built yet.
- Cede does not enforce memory limits on macOS or Windows yet. Cede rejects unsupported controls rather than replacing them with weaker controls.

## Evidence and testing rules

- Keep observed facts separate from inferred outcomes. A recorded child exit code proves the command ran; a signal alone does not prove why it died.
- Keep historical check-time limits separate from live enforced limits in text output and JSON.
- Support receipt schema 3 only. Report older receipt schemas with their schema number and file path without modifying or deleting those files.
- Measure completed work alongside interactive delay when evaluating desktop protection policy.
- Test policy rules through the public executable with private, temporary state. Never run real stress load or privileged setup in tests.

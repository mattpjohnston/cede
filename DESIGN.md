# The decision is the handoff

The first question is **did my work run?** Lead with the outcome, then show the
evidence and the next permitted action. A process disappearing is not proof it
finished. A request refused before launch is not a failed test.

- Keep application stdout intact. Print the identifier and diagnostics on stderr.
  A new client reads the same saved observation in text or versioned JSON.
- Separate everything requested, measured and actually enforced. Show units,
  host, owner and observation time. Historical readings are not live headroom.
- If the collector disappears, report the outcome as unknown. Do not suggest
  blindly repeating work that may have run.
- A future live view must distinguish waiting, deferred without queuing and
  stale status. Preserve selection and keyboard focus during refresh. Don't
  signal a state by colour alone or move a target under the pointer.
- A receipt conveys evidence, not permission. Recheck identity and permissions
  at the time of any future action. A pending cancellation is not a result.

The first demonstration is the exit-75 comparison in the README. Future views
should open that same workload, not a dashboard of unrelated machine readings.

# Trust and recovery

This is a development prototype for a single user on a trusted machine. Cede
does not sandbox arbitrary code. Do not run it as root or give it untrusted
state directories. Use a private local filesystem. The same OS user can
alter receipts, move processes or bypass the launcher. An ID is not a credential.

Receipts include host, numeric user, timing, capacity and exit information.
Cede does not persist command arguments, output or environment. Shell history,
process listings and external supervisors may still record commands. Never
supply secrets in arguments. Do not publish raw receipts without review.

If a launcher is interrupted, inspect the actual workload before repeating it.
An uncollected receipt may represent work that is still running. If the store
fills with unresolved records, stop new launches, investigate those attempts
and archive only verified inactive records outside the state directory.

Report sensitive issues privately to the repository owner. Do not include
tokens, command lines or unrelated process details.

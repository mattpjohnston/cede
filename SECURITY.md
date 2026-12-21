# Trust and recovery

Use Cede as an ordinary user on a trusted machine. It does not isolate untrusted
code. Keep the state directory on a private local filesystem. Anyone with your
account can alter receipts or bypass the launcher. A receipt ID grants no access.

Receipts contain the host, numeric user ID, times, memory readings and outcome.
The cgroup paths can reveal account names and systemd unit names. Do not
put sensitive information in those names. Cede does not copy the command
arguments, output or environment into the receipt. Shell
history, process listings and other supervisors may record arguments.
Keep secrets out of commands. Review receipts before sharing them.

If Cede stops before it collects an exit status, check whether the command is
still running. If unresolved attempts fill the store, stop new launches.
Investigate each attempt before moving its receipt out of the state directory.

Use `serve` only with trusted clients in the same account and cgroup.
The child inherits the service environment, including its search path.
Do not give the service credentials the command should not have. Close
the service only after checking for unfinished work. If the service stops
unexpectedly, check what the command changed before starting another one.
`cede serve` writes a mode `0600` authorization token to `owner.token` inside
the mode `0700` state directory. `cede cancel` requires both a matching peer
user ID and that token. A receipt ID alone grants no control access.

Report sensitive issues privately to the repository owner. Omit tokens,
command lines and details about other processes.

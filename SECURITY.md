# Trust and recovery

Use Cede as an ordinary user on a trusted machine. It does not isolate untrusted
code. Keep the state directory on a private local filesystem. Anyone with your
account can alter receipts or bypass the launcher. A receipt ID grants no access.

Receipts contain the host, numeric user ID, times, memory readings and outcome.
Cede does not save command arguments, output or environment variables. Shell
history, process listings and other supervisors may record arguments.
Keep secrets out of commands. Review receipts before sharing them.

If Cede stops before it collects an exit status, check whether the command is
still running. If unresolved attempts fill the store, stop new launches.
Investigate each attempt before moving its receipt out of the state directory.

Report sensitive issues privately to the repository owner. Omit tokens,
command lines and details about other processes.

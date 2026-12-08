# [cloudeng.io/macos/cmd/seatbelt](https://pkg.go.dev/cloudeng.io/macos/cmd/seatbelt?tab=doc)


Command `seatbelt` runs commands under `seatbelt` policies described by a
cloudeng.io/cmdutil/permissions configuration, and answers the pre-tool
hooks of agent harnesses so that the commands an agent runs are confined by
the kernel rather than by a pattern match.

The exec subcommand replaces itself with the command under the composed
profile; the run subcommand runs the command as a child process, which lets
it stay alive alongside it to serve the local network proxy the matched
action's netacl rules are enforced by.

The hook subcommand answers a PreToolUse hook by making the same decision
and then rewriting the command to run under run, which is what turns
a decision a harness need not respect into a policy the kernel does.
It rewrites to run rather than exec because a harness may hand it a command
line with netacl rules, and enforcing those needs a process left over to
proxy them.



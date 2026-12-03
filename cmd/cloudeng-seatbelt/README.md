# [cloudeng.io/macos/cmd/cloudeng-seatbelt](https://pkg.go.dev/cloudeng.io/macos/cmd/cloudeng-seatbelt?tab=doc)


Command `cloudeng-seatbelt` runs commands under seatbelt policies described
by a cloudeng.io/cmdutil/permissions configuration, and answers the pre-tool
hooks of agent harnesses so that the commands an agent runs are confined by
the kernel rather than by a pattern match.

The run subcommand is the enforcement point: it matches a command line
against the configuration, composes the profile the matched action
describes, applies it, and becomes the command. The hook subcommand answers
a PreToolUse hook by making the same decision and then rewriting the command
to run under run, which is what turns a decision a harness need not respect
into a policy the kernel does.



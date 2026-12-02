# [cloudeng.io/macos/cmd/cloudeng-seatbelt-helper](https://pkg.go.dev/cloudeng.io/macos/cmd/cloudeng-seatbelt-helper?tab=doc)


Command `cloudeng-seatbelt-helper` runs one command under one seatbelt profile.
It reads the profile from file descriptor 3, applies it to itself, and then
becomes the command.

# Usage

    `cloudeng-seatbelt-helper` /absolute/path/to/command [arguments...]   3</profile.sb

It exists because a seatbelt profile can only be applied once per process
and cannot be changed afterwards, so a policy per command invocation means
a process per command invocation, and because Go cannot apply one between
fork and exec. A caller that wants to run a command under a composed policy
spawns this with the profile on a pipe, and what it spawns is the command,
already confined.

It is deliberately tiny and takes no decisions. It applies whatever profile
it is given to whatever command it is given, so it confers nothing on its
caller: it can only remove access, never add any, and a process that runs
it ends up with less than it started with. The policy decisions belong in
whatever spawns it, which must not itself be confined, since it has to be
able to spawn a process that applies a different profile each time.

The profile arrives on a descriptor rather than as a path or an argument so
that there is no file for anything to swap between being written and being
read, and no copy of the policy in the process arguments of the confined
process.



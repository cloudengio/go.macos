# [cloudeng.io/macos/cmd/cloudeng-seatbelt-helper](https://pkg.go.dev/cloudeng.io/macos/cmd/cloudeng-seatbelt-helper?tab=doc)


Command `cloudeng-seatbelt-helper` runs one command under one seatbelt
profile. It reads the profile from a file descriptor, applies it to itself,
and then becomes the command.

# Usage

    `cloudeng-seatbelt-helper` [flags] /absolute/path/to/command [arguments...]

    -profile-fd N    read the profile from this descriptor (default 3)
    -path P          exec this program, taking the first argument as its argv[0]

So the simplest invocation is:

    `cloudeng-seatbelt-helper` /bin/echo hello   3</profile.sb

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

The descriptor is a flag rather than a fixed number because a caller
may have descriptors of its own to pass on. os/exec assigns ExtraFiles
from 3 upwards, so a fixed 3 would collide with the caller's first
one and the profile would be read from the wrong descriptor; see
cloudeng.io/macos/machutils/seatbelt/sbexec, which appends its pipe to
whatever the caller already had and says which number it landed on.



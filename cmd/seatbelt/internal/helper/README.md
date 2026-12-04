# Package [cloudeng.io/macos/cmd/seatbelt/internal/helper](https://pkg.go.dev/cloudeng.io/macos/cmd/seatbelt/internal/helper?tab=doc)

```go
import cloudeng.io/macos/cmd/seatbelt/internal/helper
```

Package helper runs one command under one seatbelt profile. It reads the
profile from a file descriptor, applies it to the calling process, and then
becomes the command.

It is the implementation of the seatbelt command's helper subcommand,
which is how a caller reaches it:

    seatbelt helper [flags] /absolute/path/to/command [arguments...]   3</profile.sb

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

A caller written in Go needs none of this: sbexec does the same thing for
an os/exec.Cmd by re-execing the calling program, with no second process to
name and no descriptor to agree on. This is for everything else.

## Constants
### DefaultProfileFD
```go
const DefaultProfileFD = 3
```
DefaultProfileFD is the descriptor the profile is read from unless another
is named. It is the first free one after the standard three, which is what
os/exec's ExtraFiles assigns to the first file a caller passes.



## Functions
### Func Capture
```go
func Capture(args []string) error
```
Capture secures the profile descriptor, and must be called as the first
thing main does.

It exists because this is a subcommand of a larger binary rather than a
binary of its own. The profile arrives on a descriptor agreed in advance,
and a descriptor number only means anything while nothing else has taken it:
the Go runtime creates internal pipes of its own - for signal delivery,
which cmdutil/subcmd installs before it runs any subcommand - and those
take the lowest free descriptors. If the profile descriptor is not open,
the runtime takes its number, and a read of it then blocks forever on a pipe
nothing will ever write to, rather than failing. The tiny standalone binary
this replaced could not hit that, because it opened nothing before reading.

So the descriptor is duplicated here, while the only thing that has run is
main. After that the number may be reused by anything; what Run reads is the
duplicate.

args are the arguments after the program name. Capture does nothing unless
they name the helper subcommand, and it parses only enough of them to find
the descriptor: flag parsing proper happens later, and by then it is too
late.

### Func Run
```go
func Run(profileFD int, path string, argv []string) error
```
Run reads a profile from profileFD, applies it to this process, and execs
argv. It returns only on failure, since on success this process is the
command.

path is the program to exec; empty means argv[0], which is the form a caller
writing the invocation by hand would use. Naming it separately is what lets
the command keep the argv[0] its caller chose, which os/exec sets to the
name as written rather than to the resolved path.



## Types
### Type Flags
```go
type Flags struct {
	ProfileFD int    `subcmd:"profile-fd,3,the descriptor the profile is read from"`
	Path      string `subcmd:"path,,the program to exec if it is not the first argument; the first argument is then the command's argv[0]"`
}
```
Flags are the helper subcommand's flags.






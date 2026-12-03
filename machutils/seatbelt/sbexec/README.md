# Package [cloudeng.io/macos/machutils/seatbelt/sbexec](https://pkg.go.dev/cloudeng.io/macos/machutils/seatbelt/sbexec?tab=doc)

```go
import cloudeng.io/macos/machutils/seatbelt/sbexec
```

Package sbexec runs an os/exec.Cmd under a seatbelt profile.

    cmd := exec.Command("/bin/sh", "-c", "echo hello")
    cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
    err := sbexec.Run(profile, cmd)

Importing the package is all a program has to do. The Cmd is still a Cmd:
stdio, pipes, Dir and Env, exit codes, signals, process groups,
CommandContext cancellation and ProcessState all behave as they would for an
unconfined command, because the command ends up a direct child of the caller
holding the caller's own descriptors.

# How a command gets confined

A seatbelt profile can only be applied by the process it applies to, is
applied once, and is inherited by every descendant. So confining one command
on its own means a fresh process that applies the profile to itself and then
execs - and Go cannot run code between fork and exec.

That fresh process is this binary, re-exec'd. [Confine] points the Cmd at
os.Executable, leaves the command's real path and the profile's descriptor
in [Env], and this package's init function picks them up in the child,
applies the profile and execs. There is nothing to call and no second binary
to deploy.

Two consequences follow from applying the profile before the exec. The
profile has to permit exec'ing the command; when it does not, the command
exits 126 with the reason on standard error rather than dying silently.
And confining anything requires an unconfined caller, because a profile
cannot be narrowed once applied - so these functions fail when called from a
process that is already confined.

# Scope

This package takes a rendered profile and a command. It does not compose
profiles, decide which profile a command should get, or know anything about
policy: see cloudeng.io/macos/machutils/seatbelt for the profile model.

## Constants
### Env
```go
const Env = "CLOUDENG_SBEXEC"
```
Env is the environment variable that carries a profile from the caller to
the process that applies it: the descriptor the profile arrives on and the
path of the command to exec, separated by a colon.

[Confine] sets it on os/exec.Cmd.Env and nowhere else. The calling process
never has it set, which is why this package's init function does nothing
there; the only process that finds it set is the one Confine prepared for
the purpose, and that process removes it before exec'ing the command,
so neither the command nor anything the command starts inherits it.

A caller that replaces Cmd.Env after calling Confine removes it,
and the child then runs the calling program's own main under the command's
arguments. Set Cmd.Env before confining, not after.



## Variables
### ErrEmptyProfile, ErrNotAbsolute, ErrAlreadyConfined, ErrAlreadyStarted
```go
// ErrEmptyProfile is returned for a profile with no content. An empty
// profile is not a policy that denies everything; it is one that fails to
// compile.
ErrEmptyProfile = errors.New("the profile is empty")
// ErrNotAbsolute is returned when the command is not an absolute path.
// A profile's rules name resolved paths, and the confined process execs
// the command by the path it is given.
ErrNotAbsolute = errors.New("the command must be an absolute path")
// ErrAlreadyConfined is returned when a command has already been confined.
// Confining twice would apply only the second profile and discard the
// first.
ErrAlreadyConfined = errors.New("the command has already been confined")
// ErrAlreadyStarted is returned when a command has already been started,
// at which point there is nothing left to confine.
ErrAlreadyStarted = errors.New("the command has already been started")

```
The errors Confine returns. Each of them is a refusal to start the command,
because a command that runs less confined than its caller asked for is worse
than one that does not run.



## Functions
### Func Confine
```go
func Confine(profile string, cmd *exec.Cmd) error
```
Confine rewrites cmd so that starting it runs the command under profile.
[Run] and [Start] are two lines each on top of it; it is exported because
what happens to the Cmd afterwards is the caller's business - Output,
StdoutPipe, Start and Wait, or handing it to something that takes a
*exec.Cmd.

Three things about cmd change. os/exec.Cmd.Path becomes this executable,
so Cmd.String and any error quoting the command name it rather than the
command; os/exec.Cmd.Args is untouched, so the command still sees the argv,
argv[0] included, that its caller chose. The profile is appended to
os/exec.Cmd.ExtraFiles, after whatever the caller put there, so the caller's
own descriptors keep the numbers os/exec would have given them. And [Env] is
added to os/exec.Cmd.Env.

The appended descriptor is the caller's to close once the command has
started (or if Start fails), since os/exec does not close ExtraFiles.
Run and Start do it; a caller using Confine directly should close the last
element of cmd.ExtraFiles after Start returns so the pipe writer goroutine
can exit even on error.

### Func Run
```go
func Run(profile string, cmd *exec.Cmd) error
```
Run confines cmd with profile and runs it, returning what os/exec.Cmd.Run
returns. A command that could not be confined is not started, and that error
is returned instead.

### Func Start
```go
func Start(profile string, cmd *exec.Cmd) error
```
Start confines cmd with profile and starts it, returning what
os/exec.Cmd.Start returns. The caller waits for it with os/exec.Cmd.Wait,
as for any other command.



## Examples
### [ExampleConfine](https://pkg.go.dev/cloudeng.io/macos/machutils/seatbelt/sbexec?tab=doc#example-Confine)
ExampleConfine shows why Confine is exported rather than left inside Run:
what happens to the Cmd afterwards is the caller's business, and all of
os/exec still works on it.

### [ExampleRun](https://pkg.go.dev/cloudeng.io/macos/machutils/seatbelt/sbexec?tab=doc#example-Run)
ExampleRun is the whole of the package: render a profile, build an exec.Cmd
as usual, run it. It is not run here because the profile names directories
that only a real one would.





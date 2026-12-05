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

This package takes a rendered profile and a command. Every low-level detail
is here: [Apply] is the cgo call into libsandbox, [Exec] applies a profile
and replaces the process with the command, and [Run], [Start] and [Confine]
are the os/exec surface built on them.

It does not compose profiles, decide which profile a command should get,
or know anything about policy: see cloudeng.io/macos/machutils/seatbelt for
the profile model.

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

### ErrApplyFailed
```go
ErrApplyFailed = errors.New("failed to apply the seatbelt profile")

```
ErrApplyFailed is returned when the kernel refuses a profile. The most
common reason by far is that the process has already applied one: a profile
can only be applied once per process, and a second attempt fails with EPERM
even if it would narrow rather than widen the policy.

### ErrCgoDisabled
```go
ErrCgoDisabled = errors.New("cgo is required to apply a seatbelt profile")

```
ErrCgoDisabled is returned when a profile is applied in an environment where
cgo is disabled. The sandbox is reached through libsandbox, for which no
syscall wrapper is available.

### ErrNoCommand
```go
ErrNoCommand = errors.New("no absolute path to a command to execute")

```
ErrNoCommand is returned by Exec when it is given no command to run,
or one that is not an absolute path. Seatbelt policies are written in terms
of resolved paths, so the caller, not the environment, decides which binary
runs.

### ErrUnsupportedPlatform
```go
ErrUnsupportedPlatform = errors.New("seatbelt profiles can only be applied on macOS")

```
ErrUnsupportedPlatform is returned when a profile is applied on a platform
that has no seatbelt. Profiles can still be built and rendered anywhere,
which is what allows them to be unit tested off a macOS host.



## Functions
### Func Apply
```go
func Apply(profile string) error
```
Apply applies profile, which must be SBPL as rendered by Profile.SBPL,
to the running process. It takes effect immediately, is inherited by every
child and survives exec.

It can only be done once. A process that has already applied a profile
cannot apply another, so this returns an error wrapping ErrApplyFailed
on a second call even for a profile that would narrow the policy further.
There is likewise no way to remove or widen a profile, and no way to ask
the kernel whether one is in effect: a caller that needs to know has to
remember.

The practical consequence is that a policy per command invocation means a
process per command invocation. See Exec.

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

### Func Exec
```go
func Exec(profile string, argv, env []string) error
```
Exec applies profile to the running process and then replaces it with the
command named by argv[0], which must be an absolute path. It returns only on
failure.

This is the whole of how a policy is attached to a command invocation.
The profile has to be applied by the process that is about to become the
command, before it becomes it, because by the time the command is running
it is too late to confine it and because the policy cannot be changed
afterwards. A caller that wants to run several commands under different
policies therefore needs a fresh process for each, which is what makes
this the entry point of a helper binary rather than something a long-lived
process calls.

The profile has to satisfy the dynamic loader of the new image as well as
the command itself. Loader in cloudeng.io/macos/machutils/seatbelt/sbpl
documents what the loader was measured to need, which is less than is
usually assumed; what the command needs in order to do its work is a
separate question and a larger one.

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





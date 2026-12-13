# Package [cloudeng.io/macos/machutils/seatbelt](https://pkg.go.dev/cloudeng.io/macos/machutils/seatbelt?tab=doc)

```go
import cloudeng.io/macos/machutils/seatbelt
```

Package seatbelt runs a command under a macOS seatbelt policy chosen for
that one invocation, as a cloudeng.io/cmdutil/permissions configuration
describes it.

Seatbelt is the TrustedBSD mandatory access control layer that the macOS
App Sandbox is built on. Unlike the App Sandbox it requires no entitlement,
no provisioning profile and no container, and the policy is chosen when a
process starts rather than when its binary is signed. That is what makes a
different policy per command invocation possible.

[Compile] turns a configuration into a [Matcher]. [Matcher.Eval] answers,
for one request, what sandbox profile language (SBPL) profile it should run
under - or that it may not run at all. [Matcher.Exec] and [Matcher.Run] then
run it under that profile.

    cfg, err := permissions.ParseYAMLFiles(ctx, files)
    m, err := seatbelt.Compile(ctx, cfg)
    err = m.Run(ctx, cmd)

# What the kernel imposes on the design

A profile is applied once per process. It is inherited by children and
survives exec, but a process that is already sandboxed cannot apply a second
profile at all: applying one fails with EPERM, whether the second profile
would widen or narrow what the first allows. A policy therefore cannot be
tightened from inside the sandbox, by a shim, a wrapper or anything else,
and a whole profile has to be settled before the process starts. That is why
a policy per command invocation means a process per command invocation.

A profile that denies by default blocks name resolution, so a process
confined to a local proxy cannot resolve hostnames and must leave that to
the proxy.

A profile applied before exec has to satisfy the dynamic loader of the
image that is about to replace the process, as well as the command itself.
What that was measured to be is smaller than it is usually assumed to be -
the system libraries come from the dyld shared cache rather than being read
from disk, so no read rule covers them and none is needed - but it is not
empty, and a profile missing any of it aborts the command during exec with
no output and nothing to attribute the failure to. Eval always emits it,
from cloudeng.io/macos/machutils/seatbelt/sbpl.

Seatbelt is containment for a cooperative but untrusted process, not
isolation. Note in particular that denying network access is not by itself
containment of egress: a reachable Mach service does network-adjacent work
on a process's behalf, and what stops it is a check inside that service
rather than anything in the profile.

# Scope

This package is the entry point and holds no mechanism of its own.
The permissions vocabulary a configuration is written in, and how each
permission renders, are in cloudeng.io/macos/machutils/seatbelt/cmdperms.
The SBPL itself is in cloudeng.io/macos/machutils/seatbelt/sbpl. Applying
a profile to a process is in cloudeng.io/macos/machutils/seatbelt/sbexec,
which is where the cgo call into libsandbox lives.

Compile and Eval need neither cgo nor macOS, so what a configuration decides
can be tested anywhere; Exec and Run need both.

## Variables
### ErrEnvNotFromPolicy
```go
ErrEnvNotFromPolicy = errors.New("the command's environment comes from the policy: leave Cmd.Env unset")

```
ErrEnvNotFromPolicy is returned by [Matcher.Run] for a command whose Env
the caller has already set. The environment a command is given is part of
what the configuration decided, so Run takes it from the decision; replacing
a caller's Env silently would discard whatever they meant by setting it,
and using theirs would discard half of what the configuration said.



## Types
### Type Adjustment
```go
type Adjustment struct {
	// AllowFragments are SBPL fragments appended to the profile's grants,
	// emitted verbatim; see [cmdperms.Profile].
	AllowFragments []string
	// Env, if not nil, is applied to the environment that the decision
	// produced and returns the one the command is given.
	Env func(env []string) []string
	// Done, if not nil, is called once the command has exited, or if it could
	// not be started.
	Done func()
}
```
Adjustment is what a [DecisionHook] adds to what the configuration decided.
Every field is optional.


### Type DecisionHook
```go
type DecisionHook func(ctx context.Context, dec *permissions.Decision) (Adjustment, error)
```
DecisionHook is called with the decision for an allowed command,
before its profile is rendered. It is for a caller that has to act on the
decision to finish the profile - starting a proxy for the network ACLs that
[permissions.Decision.NetACLs] carries, say, and granting access to its
port. An error refuses the command.


### Type Matcher
```go
type Matcher struct {
	*permissions.Policy
}
```
Matcher answers, for one request, what policy it should run under - or that
it may not run at all. It is what [Compile] returns and the entry point to
this package.

### Functions

```go
func Compile(ctx context.Context, cfg *permissions.Config) (*Matcher, error)
```
Compile compiles cfg into a Matcher, against the registries
[cmdperms.Compile] wires: the permissions package's own for the action and
environment functions, and the seatbelt ones for the rest.

Reading a configuration is left where it already works. The permissions
package parses both dialects, from files or from bytes, and expands ${NAME}
as it reads, which is how a policy names something known only at launch time
- the port a proxy was given, or the directory a task was told to work in:

    cfg, err := permissions.ParseYAMLFiles(ctx, files,
    	cmdyaml.WithExpandMapping(os.Getenv))
    m, err := seatbelt.Compile(ctx, cfg)


```go
func CompileScoped(ctx context.Context, cfg *permissions.Config, scope cmdperms.Scope) (*Matcher, error)
```
CompileScoped compiles cfg with optional action/parent-action scoping into a
Matcher.



### Methods

```go
func (m *Matcher) Check(ctx context.Context, argv, env []string) (bool, string)
```
Check implements [cmdrunner.Checker], reporting what the configuration
would decide for argv without running it. As for [Matcher.Starter],
argv[0] is resolved to the program that would run, and a command that cannot
be resolved is refused.


```go
func (m *Matcher) Eval(ctx context.Context, argv ...string) (string, *permissions.Decision, error)
```
Eval returns the SBPL argv should run under, and the decision that produced
it. It is [cmdperms.Eval] against this process's own environment, which the
configuration's environment filters are applied to.

See cmdperms.Eval for what is returned for a command the configuration
denies.


```go
func (m *Matcher) Exec(ctx context.Context, argv ...string) error
```
Exec applies what Eval decides for argv and replaces this process with the
command. It returns only on failure.

A profile is applied once per process and cannot be replaced, so attaching a
policy to a command invocation means a process per command invocation: this
is the entry point of a helper binary rather than something a long-lived
process calls. [Matcher.Run] is the form for a process that wants to stay
alive and run the command as a child.


```go
func (m *Matcher) Run(ctx context.Context, cmd *exec.Cmd) error
```
Run runs cmd as a child of this process under what Eval decides for it,
returning what os/exec.Cmd.Run returns. Unlike [Matcher.Exec] it leaves the
caller running, so one process can run many commands under policies of their
own.

cmd supplies everything about how the command runs that the
configuration has no opinion on - stdio and pipes, Dir, the context
of os/exec.CommandContext, Cancel and WaitDelay - and it stays a Cmd
afterwards, so Wait, ProcessState and exit codes behave as they would for
an unconfined command. Build it with os/exec.Command and leave the rest to
this:

    cmd := exec.Command(argv[0], argv[1:]...)
    cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
    err := m.Run(ctx, cmd)

Path, Args and Env are taken from the decision rather than from cmd,
because those three are what the configuration decided and using the
caller's would discard it. A cmd with its Env already set is refused with
[ErrEnvNotFromPolicy] rather than having it replaced silently, since one
file governs both the kernel policy and the environment and a caller who set
Env meant something by it.


```go
func (m *Matcher) Starter(opts ...StarterOption) cmdrunner.ProcessStarter
```
Starter returns a [cmdrunner.ProcessStarter] that runs each command
under the profile that the matcher decides for it. A command that the
configuration does not allow is refused with an error that wraps both
[cmdrunner.ErrDenied] and [cmdperms.ErrNotAllowed].

Cmd.Env is what the configuration's environment filters are applied to,
so an environment set through the Chain or Spec is subject to the policy,
as it is for cmdperm. This differs from [Matcher.Run], which requires
Cmd.Env to be unset and starts from this process's own environment.

The configuration is matched against Cmd.Path, the program that will run,
made absolute, rather than the name in Cmd.Args[0], so that a rule applies
however the command is named. Cmd.Path must be a program that exists.




### Type StarterOption
```go
type StarterOption func(*starter)
```
StarterOption configures [Matcher.Starter].

### Functions

```go
func WithDecisionHook(h DecisionHook) StarterOption
```
WithDecisionHook sets the hook called for each allowed command.


```go
func WithProfileObserver(f func(action string, env []string, profile string)) StarterOption
```
WithProfileObserver sets a function that is called with the action matched,
the environment the command is given and the profile it runs under, just
before it starts. It is for showing what a command was allowed to do.








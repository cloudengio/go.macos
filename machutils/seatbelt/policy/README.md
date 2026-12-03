# Package [cloudeng.io/macos/machutils/seatbelt/policy](https://pkg.go.dev/cloudeng.io/macos/machutils/seatbelt/policy?tab=doc)

```go
import cloudeng.io/macos/machutils/seatbelt/policy
```

Package policy expresses seatbelt profiles as
cloudeng.io/cmdutil/permissions configuration, so that the policy a command
runs under is written in the same YAML, matched the same way, and extended
through the same registry as every other permission a command is given.

A config names actions and the permissions each one is granted.
The permission functions registered here describe a
cloudeng.io/macos/machutils/seatbelt.Profile.

[Policy] is the whole of the intended use: a compiled configuration that
answers, for one command line, what profile it should run under. [Compile]
builds one from a configuration the permissions package has already parsed.

    cfg, err := permissions.ParseYAMLFiles(ctx, []string{"policy.yaml"},
    	cmdyaml.WithExpandMapping(os.Getenv))
    pol, err := policy.Compile(ctx, cfg, policy.WithLoader())

    dec, err := pol.Decide(ctx, policy.Command("/usr/bin/git", "status"))
    // dec.Profile is composed and checked; dec.Argv and dec.Env are what to run.

Reading a configuration is left where it already works: the permissions
package parses both dialects, from files or bytes, and expands ${NAME} as
it reads, which is how a policy names something known only at launch time.
The options here are the ones that pertain to building a policy from a
parsed configuration - the base, the bound, and any extra registries.

[Policy.Decide] matches the action, refuses a command the configuration
denies, composes the profile onto a base, clamps it by a bound, and checks
that the result permits executing the command - that last one because a
profile which does not aborts the command during exec, before it can produce
any output, with nothing anywhere to say what was refused.

[Registry], [Profile], [Compose] and [Describe] are the pieces it is
built from, for a caller that already holds a [permissions.Decision] from
elsewhere. A caller starting from a configuration file wants Policy.

This package stops at the profile. Applying one to a command is
cloudeng.io/macos/machutils/seatbelt/sbexec:

    sbpl, err := dec.SBPL()
    cmd := exec.Command(dec.Argv[0], dec.Argv[1:]...)
    cmd.Env = dec.Env
    err = sbexec.Run(sbpl, cmd)

Using dec.Env rather than the caller's own environment is not optional
bookkeeping. One configuration governs both the kernel policy and the
environment, so a credential the policy excluded reaches the command anyway
if the environment is taken from somewhere else.

Most of them are the essential vocabulary every implementation of
[permissions.Config] must provide, and mean here what they mean anywhere:
read_fs, write_fs, exec_fs, their _file variants, net_connect and signal.
The rest are specific to seatbelt - mach_lookup and process - and a
configuration using them is naming the platform it needs. What a profile
cannot enforce as written is refused when the configuration is compiled:
net_connect confines egress to named ports on the loopback interface,
which is what running a command against a local proxy needs, and a target
naming anything else is an error rather than something quietly narrowed.

Every target signal accepts is expressible, which was measured rather than
assumed; signal.go documents the mapping and the two cases where it is not
one to one. Signals to the command's own process are permitted by every
profile, because the kernel does not gate them and no filter withholds them.

# What the match does and does not do

Actions are matched by regular expression against a command line, which is
what the tools this is meant to work with already do, and matching a command
line is not a security boundary: a string can be written more ways than a
pattern can anticipate. The difference is what the match is for. Here it
selects a policy, and the kernel then enforces that policy on the syscalls
the command actually makes, whatever its command line said. A command that
matches the wrong action gets the wrong profile; it does not get no profile.

Three things keep that honest, and a configuration that omits them is
relying on the match after all:

A config denies by default. [permissions.Policy.CheckAction] returns a
decision that is not allowed when no action matches, so an unanticipated
command line fails closed rather than running unconfined.

Withheld paths hold whatever the match cannot. A path withheld with
!read_fs(...) is withheld from every action that is granted, because
restrictions accumulate through every part of a [seatbelt.Composition] and
nothing composes them away.

A bound limits what any match can grant. [WithBound] passes it to
[seatbelt.Composition] as a bound, which cannot widen anything, so the worst
a mismatched action can do is bounded by something written once rather than
by the pattern that matched.

# Granting and withholding

Polarity comes from the configuration, not from the permission: a plain
expression grants and a ! expression withholds. Read, write and exec
can be withheld, since a profile can exclude paths from what it grants.
The other dimensions cannot - a profile has no way to withhold one Mach
service while granting the rest, or one port, or one class of signal target
- so !mach_lookup(...), !net_connect(...), !signal(...) and !process(...)
are refused when the decision is turned into a profile rather than accepted
and silently ignored; see [ErrCannotWithhold].

## Constants
### KindMach, KindProcess
```go
const (
	KindMach    = "seatbelt.mach-lookup"
	KindProcess = "seatbelt.process"
)
```
The kinds of request and permission this package adds beyond the essential
kinds defined by the permissions package. A permission is only ever
evaluated against a request of its own kind, so the kind is what keeps a
rule about one dimension from answering a question about another.

Both are specific to seatbelt rather than part of the essential vocabulary:
Mach is a macOS mechanism with no counterpart elsewhere, and process control
is described differently by every mechanism that has it. The filesystem and
outbound network dimensions use the essential kinds, so a configuration
written in them says the same thing here as anywhere else.

### CapFork, CapProcessInfo, CapSysctlRead, CapPOSIXShmRead, CapStdio
```go
const (
	CapFork         = "fork"
	CapProcessInfo  = "process_info"
	CapSysctlRead   = "sysctl_read"
	CapPOSIXShmRead = "posix_shm_read"
	CapStdio        = "stdio"
)
```
The capabilities accepted by the process permission function. None is
needed to start a binary - [seatbelt.Loader] grants none of them - so a
configuration naming one is asking for something the command itself does;
see [seatbelt.Profile] for what each was measured to govern.

CapFork is the one that decides whether a command can run another program at
all, so a configuration naming it is granting more than it may look like.

Signalling is not among them. It is governed by the essential signal
function, which names the processes a command may signal rather than
granting the operation outright; see [signalPermission]. Two ways to say the
same thing would differ the moment one of them gained a target.



## Variables
### ErrCannotWithhold, ErrNoPaths, ErrCannotEnforce, ErrUnknownCapability, ErrNotAllowed, ErrCannotExec
```go
// ErrCannotWithhold is returned for a permission written with the ! form
// that a profile has no way to express as an exclusion. A profile can
// withhold a path from what it grants, but it cannot grant every Mach
// service except one, or every port except one: those dimensions are
// allow-lists with nothing to subtract from.
//
// It is an error rather than a warning because the alternative is a
// configuration that states a restriction and a profile that does not
// carry it, which is the one outcome worth refusing to produce.
ErrCannotWithhold = errors.New("permission cannot be withheld by a seatbelt profile")
// ErrNoPaths is returned by a filesystem permission function called with
// no arguments.
ErrNoPaths = errors.New("at least one path is required")
// ErrCannotEnforce is returned for an essential permission function whose
// argument says more than a seatbelt profile can express: outbound access
// to a host that is not the loopback interface, for instance.
//
// It is an error rather than a narrowing because a configuration is only
// portable if what it names is either enforced as written or refused. A
// rule quietly enforced as something narrower confines less than it says,
// and one enforced as something wider grants what it did not say.
ErrCannotEnforce = errors.New("permission cannot be enforced by a seatbelt profile")
// ErrUnknownCapability is returned for a process capability that is not
// one of those listed by Capabilities.
ErrUnknownCapability = errors.New("unknown process capability")
// ErrNotAllowed is returned by Profile and Policy.Decide for a decision
// that was not allowed, since there is no profile for a command that is not
// permitted to run. A caller that treats a denial as a profile would run
// the command confined rather than not at all.
ErrNotAllowed = errors.New("the action is not allowed")
// ErrCannotExec is returned by Policy.Decide when the composed profile
// would not permit executing the command it is for.
//
// It is checked before the command is started because of how badly the
// alternative fails: a profile that does not permit executing the command
// aborts it during exec, before it can produce any output, with nothing
// anywhere to say what was refused. Answering while there is still
// somewhere to print the answer is the difference between a diagnosable
// failure and a silent one.
ErrCannotExec = errors.New("the profile does not permit executing the command")

```



## Functions
### Func Capabilities
```go
func Capabilities() []string
```
Capabilities returns the capability names the process permission function
accepts.

### Func Compose
```go
func Compose(base seatbelt.Profile, dec permissions.Decision, bounds ...seatbelt.Profile) (seatbelt.Profile, error)
```
Compose returns the profile a command matched by dec should run under:
base with what dec grants added to it, clamped by each of bounds.

It is the permissions-facing spelling of [seatbelt.Composition], which is
where the order and its reasons are documented: base is what every command
needs, the decision is what this command needs, and a bound is what no
command may exceed however its action matched.

Withheld paths survive all of it. They accumulate rather than compose away,
which is what makes !read_fs(...) worth writing when base reads the whole
filesystem: a path withheld by the configuration is withheld from the result
even though base granted it outright.

### Func Describe
```go
func Describe(dec permissions.Decision) (granted, withheld []string)
```
Describe returns the expressions that contributed to the profile, as they
were written in the configuration, separated into those that granted and
those that withheld. Permissions from other registries are not described,
since they did not contribute.

It is for the record of what a command was allowed to do, which is worth
keeping next to the rendered profile: the profile says what the kernel was
told, and this says which lines of configuration said so.

### Func Profile
```go
func Profile(dec permissions.Decision) (seatbelt.Profile, error)
```
Profile returns the profile described by the permissions dec grants and
withholds, and nothing more. Permissions from other registries in the same
configuration, such as the environment functions, are passed over.

What it returns is what the configuration said, which is not usually a
profile a command can run under: a profile denies by default and a command
needs a good deal more than any configuration would state to get as far as
starting. Compose is what builds the profile to apply.

A decision that was not allowed has no profile and returns ErrNotAllowed,
because a profile for a command that may not run would confine it rather
than refuse it.

### Func Registry
```go
func Registry() *permissions.Registry
```
Registry returns a permissions registry holding the seatbelt permission
functions: the essential functions a platform implementation is required
to provide - the filesystem ones and net_connect - plus mach_lookup
and process, which are specific to seatbelt. Pass it to Config.Compile
alongside permissions.DefaultRegistry, which holds the essential action and
environment functions:

    pol, err := cfg.Compile(ctx, permissions.DefaultRegistry(), policy.Registry())

Those two registries satisfy permissions.VerifyEssentialFuncs between them,
which Config.Compile requires before it compiles anything.



## Types
### Type Decision
```go
type Decision struct {
	// Action is the name of the action that matched.
	Action string

	// Argv is what to execute, as the Invocation gave it.
	Argv []string

	// Env is the environment the command should be given: what the
	// configuration's environment filters made of the one offered. Using
	// anything else discards half of what the configuration said, since one
	// file governs both the kernel policy and the environment.
	Env []string

	// Profile is what to apply: the base, plus what this action grants,
	// clamped by the bound, with everything withheld removed. It has been
	// checked to permit executing Argv[0].
	Profile seatbelt.Profile

	// Granted and Withheld are the configuration expressions that produced
	// Profile, as they were written. They are the record of why a command was
	// allowed to do what it did, worth keeping next to the rendered profile.
	Granted  []string
	Withheld []string
}
```
Decision is everything the configuration said about one invocation.

### Methods

```go
func (d *Decision) SBPL() (string, error)
```
SBPL renders the profile.




### Type Invocation
```go
type Invocation struct {
	// Match is what the action patterns are applied to.
	Match []string

	// Argv is what will be executed. Argv[0] must be an absolute path: a
	// profile's rules name resolved paths, so a relative name would be
	// confined by a policy written about a different file. Resolving a name to
	// a path is the caller's job, since which PATH to resolve against is the
	// caller's decision; see [os/exec.LookPath].
	Argv []string

	// Env is the environment offered to the configuration's environment
	// filters. The environment the command should actually get is
	// [Decision.Env], which is what those filters made of this.
	Env []string
}
```
Invocation is a command line to be decided on. It separates what the
configuration's action patterns are matched against from what is actually
run, because the two are not always the same thing: a shell command line is
matched as written and run as /bin/sh -c.

### Functions

```go
func Command(path string, args ...string) Invocation
```
Command returns an Invocation for a command named by an absolute path,
which is both matched and run as given.

There is deliberately no constructor for the other shape, where a command
line is matched as written and run through a shell. That one needs a shell
named, and which shell runs a line changes what the line does and therefore
what access it needs - so it is a decision for whoever is running the
command, stated where they can see it:

    inv := policy.Invocation{
    	Match: []string{line},
    	Argv:  []string{"/bin/bash", "-c", line},
    	Env:   os.Environ(),
    }

Note also that a shell re-execs itself as the binary it really is, so a
profile naming only the shell that was asked for will not permit the command
to start; [ErrCannotExec] says as much when it happens.



### Methods

```go
func (inv Invocation) WithEnv(environ []string) Invocation
```
WithEnv returns inv with Env set.




### Type MachRequest
```go
type MachRequest struct{ Name string }
```
MachRequest asks whether the Mach service Name may be looked up.

### Methods

```go
func (MachRequest) Kind() string
```
Kind returns KindMach.




### Type Option
```go
type Option func(*options)
```
Option configures a Policy.

### Functions

```go
func WithBase(p seatbelt.Profile) Option
```
WithBase sets the profile every decision is composed onto: what a command
needs whatever the configuration says about it. Use [WithLoader] for the
measured one.

Without a base, the profile a configuration describes is almost never one a
command can run under: a Go or Rust command dies before main for want of one
sysctl-read that no configuration would think to state. That is nearly the
whole of it, which is why the base is small.


```go
func WithBound(bound *Policy) Option
```
WithBound clamps every decision by what bound grants for the same command
line: the limit no action may exceed however it matched.

The bound is a Policy rather than a Profile so that it can differ by
command, which is what makes it useful - and so that it is written in the
same configuration language as everything else. A bound that matches no
action grants nothing, and the command is refused.

A bound must grant everything it means to permit, process capabilities
included, because clamping cannot widen anything.


```go
func WithLoader() Option
```
WithLoader sets the base to [seatbelt.Loader], which is what a dynamically
linked binary was measured to need in order to reach its own first
instruction and nothing else. Every other grant a command runs under
then comes from the configuration, including the reads - the profile this
composes is deny-by-default in every dimension, so a tool that loads a
library or a data file from outside the dyld shared cache needs the path
named.


```go
func WithRegistries(regs ...*permissions.Registry) Option
```
WithRegistries adds permission registries beyond the two a seatbelt policy
always needs, which are [permissions.DefaultRegistry] for the action and
environment functions and [Registry] for the rest.




### Type Policy
```go
type Policy struct {
	// contains filtered or unexported fields
}
```
Policy is a compiled permissions configuration that answers, for one command
line, what profile it should run under - or that it may not run at all.

It is the whole of this package's intended use. The pieces it is built from
are exported too ([Registry], [Profile], [Compose], [Describe]) for a caller
that already has a [permissions.Decision] from somewhere else, but a caller
starting from a [permissions.Config] wants this.

Build one with [Compile].

### Functions

```go
func Compile(ctx context.Context, cfg *permissions.Config, opts ...Option) (*Policy, error)
```
Compile compiles cfg against the registries a seatbelt policy needs and
returns the result.

Parsing is left to the permissions package, which already does it in both
dialects, from files or from bytes, with ${NAME} expansion:

    cfg, err := permissions.ParseYAMLFiles(ctx, files,
    	cmdyaml.WithExpandMapping(os.Getenv))
    pol, err := policy.Compile(ctx, cfg, policy.WithLoader())

The expansion is how a policy names something known only at launch time -
the port a proxy was given, or the directory a task was told to work in -
and it belongs to reading the configuration rather than to this package.



### Methods

```go
func (p *Policy) Decide(ctx context.Context, inv Invocation) (*Decision, error)
```
Decide returns what the configuration says about inv, or an error saying why
the command may not run.

It does the whole of it: matches the action, refuses a command the
configuration denies, composes the profile onto the base, clamps it by
the bound, and checks that the result permits executing the command. That
last check is here rather than left to the caller because of how badly its
absence fails - a profile that does not permit executing the command aborts
it during exec, before it can produce any output, with nothing anywhere to
say what was refused.

Errors are [ErrNotAllowed] for a command the configuration denies and
[ErrCannotExec] for one whose profile would not let it start. Both are
decisions rather than malfunctions, and a caller reporting them to a user
should say so.




### Type ProcessRequest
```go
type ProcessRequest struct{ Capability string }
```
ProcessRequest asks whether the named process capability is permitted.
The names are those listed by Capabilities.

### Methods

```go
func (ProcessRequest) Kind() string
```
Kind returns KindProcess.






## Examples
### [Example](https://pkg.go.dev/cloudeng.io/macos/machutils/seatbelt/policy?tab=doc#example-)
Example shows a complete configuration taken through to the profile a
command would run under: the action is matched, the permissions it grants
become a profile, and the paths it withholds stay withheld even though the
base granted them.

The port illustrates the case a pattern-matching permission model cannot
express at all. A process confined to a local proxy has to be given the
one port the proxy is listening on, and that is not known until it is
started, so the configuration names it and the value is supplied when the
configuration is parsed.

### [ExampleCompose_bound](https://pkg.go.dev/cloudeng.io/macos/machutils/seatbelt/policy?tab=doc#example-Compose_bound)
ExampleCompose_bound shows a bound limiting what a configuration can grant.
It matters because actions are selected by matching a command line, and a
command line can be written more ways than a pattern anticipates: a bound is
the part of the policy that does not depend on the match being right.

### [ExampleProfile_withheld](https://pkg.go.dev/cloudeng.io/macos/machutils/seatbelt/policy?tab=doc#example-Profile_withheld)
ExampleProfile_withheld shows what happens when a configuration withholds
something a profile cannot express. Refusing is the point: a configuration
that states a restriction and a profile that does not carry it is the one
outcome worth failing on.





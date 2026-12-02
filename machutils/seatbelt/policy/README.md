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
cloudeng.io/macos/machutils/seatbelt.Profile, and [Compose] turns the
[permissions.Decision] for a matched action into one.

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
assumed; [SignalPermission] documents the mapping and the two cases where
it is not one to one. Signals to the command's own process are permitted by
every profile, because the kernel does not gate them and no filter withholds
them.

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

A bound limits what any match can grant. [Compose] passes it to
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
are refused by [Compose] rather than accepted and silently ignored.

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
The capabilities accepted by the process permission function. They are what
seatbelt.Baseline grants, which is more than starting a binary requires;
see [seatbelt.Profile] for which were measured to be needed and why the rest
are granted anyway.

CapFork is the one that decides whether a command can run another program at
all, so a configuration naming it is granting more than it may look like.

Signalling is not among them. It is governed by the essential signal
function, which names the processes a command may signal rather than
granting the operation outright; see [SignalPermission]. Two ways to say the
same thing would differ the moment one of them gained a target.



## Variables
### ErrCannotWithhold, ErrNoPaths, ErrCannotEnforce, ErrUnknownCapability, ErrNotAllowed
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
// ErrNotAllowed is returned by Compose for a decision that was not
// allowed, since there is no profile for a command that is not permitted
// to run. A caller that treats a denial as a profile would run the command
// confined rather than not at all.
ErrNotAllowed = errors.New("the action is not allowed")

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
### Type FilePermission
```go
type FilePermission struct {
	// contains filtered or unexported fields
}
```
FilePermission is the compiled form of the filesystem permission functions
named by permissions.FileFuncs: a set of paths in one of the three
filesystem dimensions.

### Methods

```go
func (p *FilePermission) Kind() string
```
Kind returns the kind of filesystem access this permission governs,
which is one of permissions.KindFileRead, permissions.KindFileWrite or
permissions.KindFileExec.


```go
func (p *FilePermission) Match(_ context.Context, req permissions.Request) (bool, string, error)
```
Match reports whether req names a path this permission covers.


```go
func (p *FilePermission) Paths() seatbelt.PathSet
```
Paths returns the normalized paths the permission names.


```go
func (p *FilePermission) String() string
```
String renders the permission as the expression it was written as.




### Type MachPermission
```go
type MachPermission struct {
	// contains filtered or unexported fields
}
```
MachPermission is the compiled form of mach_lookup.

### Methods

```go
func (*MachPermission) Kind() string
```
Kind returns KindMach.


```go
func (p *MachPermission) Match(_ context.Context, req permissions.Request) (bool, string, error)
```
Match reports whether req names one of the permitted services.


```go
func (p *MachPermission) Names() []string
```
Names returns the Mach service names the permission grants.


```go
func (p *MachPermission) String() string
```
String renders the permission as the expression it was written as.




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




### Type NetPermission
```go
type NetPermission struct {
	// contains filtered or unexported fields
}
```
NetPermission is the compiled form of net_connect, the essential outbound
network function.

What it can enforce is narrower than what the function can say, and the
difference is refused when the configuration is compiled rather than
narrowed silently: a profile grants outbound TCP to named ports on the
loopback interface and nothing else, because confining a process to a local
proxy is what that is for. A target naming another host, another protocol or
every port is rejected by newNetConnect, so a configuration either describes
something this implementation enforces as written or says plainly that it
does not.

### Methods

```go
func (p *NetPermission) Endpoints() []seatbelt.Endpoint
```
Endpoints returns the destinations the permission grants, as a profile
expresses them.


```go
func (*NetPermission) Kind() string
```
Kind returns permissions.KindNetConnect.


```go
func (p *NetPermission) Match(_ context.Context, req permissions.Request) (bool, string, error)
```
Match reports whether req is a connection the profile this permission
contributes to permits.

It answers for the profile rather than for the targets as written, which
differ in one way worth stating: a profile grants a port on the loopback
interface as (remote tcp "localhost:PORT"), and the kernel applies that to
the interface however the connection names it. So a target written as an
address covers a connection to the same port by name, and the other way
round, because that is what the kernel will do. Answering by target instead
would report a restriction the profile does not carry.


```go
func (p *NetPermission) String() string
```
String renders the permission as the expression it was written as.


```go
func (p *NetPermission) Targets() []permissions.NetTarget
```
Targets returns the connections the permission grants.




### Type ProcessPermission
```go
type ProcessPermission struct {
	// contains filtered or unexported fields
}
```
ProcessPermission is the compiled form of process.

### Methods

```go
func (p *ProcessPermission) Capabilities() []string
```
Capabilities returns the capabilities the permission grants.


```go
func (*ProcessPermission) Kind() string
```
Kind returns KindProcess.


```go
func (p *ProcessPermission) Match(_ context.Context, req permissions.Request) (bool, string, error)
```
Match reports whether req names one of the permitted capabilities.


```go
func (p *ProcessPermission) String() string
```
String renders the permission as the expression it was written as.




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




### Type SignalPermission
```go
type SignalPermission struct {
	// contains filtered or unexported fields
}
```
SignalPermission is the compiled form of signal, the essential permission
function governing which processes a command may signal.

Every target the function accepts is expressible in a profile, which was
measured rather than assumed, so nothing here is refused as unenforceable:

    none           no rule
    self           no rule
    process-group  (allow signal (target pgrp))
    others         (allow signal)
    any            (allow signal)

Two of those pairings are worth the explanation. none and self both render
nothing because a process can always signal itself: measured under (deny
default) with no signal rule at all, a signal to self succeeds, and there
is no filter that withholds it. And others, which the configuration defines
as every process except this one, renders the same unfiltered rule as any,
which differs from it only in including this one - so the rule is exact
rather than a widening. SBPL's own (target others) is not used: it compiles,
and was measured to grant nothing whatsoever.

### Methods

```go
func (*SignalPermission) Kind() string
```
Kind returns permissions.KindSignal.


```go
func (p *SignalPermission) Match(_ context.Context, req permissions.Request) (bool, string, error)
```
Match reports whether req is a signal the profile this permission
contributes to permits.

As with [NetPermission.Match] it answers for the profile rather than for
the target as written, and the two differ in one case: a signal to the
process itself is permitted by every profile, so it is reported as permitted
even where the target does not name it. Answering by target would report a
restriction no profile carries.


```go
func (p *SignalPermission) Signals() seatbelt.Signals
```
Signals returns the destinations the permission grants, as a profile
expresses them.


```go
func (p *SignalPermission) String() string
```
String renders the permission as the expression it was written as.


```go
func (p *SignalPermission) Target() permissions.SignalTarget
```
Target returns the target the permission was written with.






## Examples
### [Example](https://pkg.go.dev/cloudeng.io/macos/machutils/seatbelt/policy?tab=doc#example-)
Example shows a complete configuration taken through to the profile a
command would run under: the action is matched, the permissions it grants
become a profile, and the paths it withholds stay withheld even though the
baseline granted them.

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





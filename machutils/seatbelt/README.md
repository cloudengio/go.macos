# Package [cloudeng.io/macos/machutils/seatbelt](https://pkg.go.dev/cloudeng.io/macos/machutils/seatbelt?tab=doc)

```go
import cloudeng.io/macos/machutils/seatbelt
```

Package seatbelt applies macOS seatbelt policies, expressed as sandbox
profile language (SBPL) profiles, to processes.

Seatbelt is the TrustedBSD mandatory access control layer that the macOS
App Sandbox is built on. Unlike the App Sandbox it requires no entitlement,
no provisioning profile and no container, and the policy is chosen when a
process starts rather than when its binary is signed. That is what makes a
different policy per command invocation possible.

First, a profile is applied once per process. It is inherited by children
and survives exec, but a process that is already sandboxed cannot apply a
second profile at all: [Apply] fails with EPERM, whether the second profile
would widen or narrow what the first allows. A policy therefore cannot be
tightened from inside the sandbox, by a shim, a wrapper or anything else.
Composition has to happen before the process starts, which is what
[Composition] is for: a base profile, what a command needs added to it, and
an outer bound the result is clamped to, worked out in Go and applied once.

Second, a profile that denies by default blocks name resolution, so a
process confined to a local proxy cannot resolve hostnames and must leave
that to the proxy.

Third, and least obviously: a profile applied before exec has to satisfy
the dynamic loader of the image that is about to replace the process,
as well as the command itself. [Loader] is what that was measured to be,
and it is smaller than it is usually assumed to be - the system libraries
come from the dyld shared cache rather than being read from disk, so no read
rule covers them and none is needed. What a command then needs in order to
do its work is a grant it asks for, not something the loader exacts.

The ways a profile can be wrong without saying so deserve their own warning,
because all of them end in EPERM with nothing to attribute it to, and two
of them abort the command during exec before it can produce any output:
seatbelt matches paths as the process spells them and as the rule spells
them, so a rule has to name the resolved path while the links leading to
it have to be separately traversable; resolving a path reads the metadata
of every directory on the way to it; and scoping reads by path requires
permitting a read of the root directory itself. [Profile.SBPL] emits the
rules all three need, which is the main reason to build a profile with
[Profile] rather than write one by hand and pass it to [Apply].

Seatbelt is containment for a cooperative but untrusted process, not
isolation. Note in particular that denying network access is not by itself
containment of egress: a reachable Mach service does network-adjacent work
on a process's behalf, and what stops it is a check inside that service
rather than anything in the profile. A profile that matters should name the
Mach services it allows rather than setting [MachSet.All]; see [MachSet] for
what a broad grant does and does not buy.

## Constants
### LocalhostHost
```go
const LocalhostHost = "localhost"
```
LocalhostHost is the only host an Endpoint can name today. See Endpoint.



## Variables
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

### ErrInvalidMachName
```go
ErrInvalidMachName = errors.New("invalid mach service name")

```
ErrInvalidMachName is returned when a Mach service name contains
characters that are not valid in one, which for the same reason as
ErrPathNotRepresentable cannot be written into a profile.

### ErrInvalidPort
```go
ErrInvalidPort = errors.New("invalid tcp port")

```
ErrInvalidPort is returned when a TCP port falls outside 1-65535.

### ErrNoCommand
```go
ErrNoCommand = errors.New("no absolute path to a command to execute")

```
ErrNoCommand is returned by Exec when it is given no command to run,
or one that is not an absolute path. Seatbelt policies are written in terms
of resolved paths, so the caller, not the environment, decides which binary
runs.

### ErrPathNotAbsolute
```go
ErrPathNotAbsolute = errors.New("path is not absolute")

```
ErrPathNotAbsolute is returned when a filesystem filter is given a relative
path. Seatbelt matches absolute, resolved paths and has no notion of a
working directory, so a relative path cannot be expressed at all.

### ErrPathNotRepresentable
```go
ErrPathNotRepresentable = errors.New("path cannot be represented in a seatbelt profile")

```
ErrPathNotRepresentable is returned when a path cannot be written into a
profile, because it contains a character that would end or escape the quoted
string it appears in.

### ErrUnsupportedEndpoint
```go
ErrUnsupportedEndpoint = errors.New("outbound endpoint cannot be expressed in a seatbelt profile")

```
ErrUnsupportedEndpoint is returned for an outbound endpoint naming
something a profile cannot express, which today is anything but the loopback
interface. It is an error rather than a rule that is rendered and does not
match, since the latter grants nothing and says nothing. See Endpoint.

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
the command itself. Loader documents what the loader was measured to need,
which is less than is usually assumed; what the command needs in order to do
its work is a separate question and a larger one.



## Types
### Type Access
```go
type Access struct {
	// Allow is the paths this dimension grants.
	Allow PathSet
	// Deny is the paths withheld from Allow. A path it names need not be one
	// Allow covers: withholding something already denied is harmless.
	Deny PathSet
}
```
Access is one dimension of filesystem access: the paths it grants, and the
paths withheld from that grant.

The two are not symmetrical and the asymmetry is the point. Allow is a grant
and composes like one: widening a profile adds grants, clamping it to a
bound keeps only what both permit. Deny is a restriction and composes only
one way - restrictions accumulate, and neither widening nor clamping can
remove one. See Composition.

Withholding exists because the useful grant is almost always "this tree
except a few things in it": a home directory without its credentials,
a repository without its .git/hooks. Enumerating the rest of a tree instead
is both unreadable and wrong the moment a directory is added to it. Deny
narrows only the dimension it belongs to: a path withheld from Read is still
writable unless Write withholds it too.

SBPL rules are last-match-wins, which is what makes withholding expressible
at all: Profile.SBPL emits every Deny after every Allow, so the Deny
decides. It is also why Deny is a second set rather than a negative entry in
the first - the rules have to be ordered, and a set has no order.

### Functions

```go
func Everything() Access
```
Everything returns access to the whole filesystem, withholding nothing.
It is useful as the permissive side of a clamp, and as a starting point to
be narrowed; it is not a reasonable grant in a profile that is relied upon.




### Type Composition
```go
type Composition struct {
	// Base is the profile the others are applied to. The zero Profile grants
	// nothing, so an omitted Base means the grants stand alone.
	Base Profile
	// Grants are merged into Base in order.
	Grants []Profile
	// Bounds each clamp the result, in order.
	Bounds []Profile
}
```
Composition builds the profile a command runs under. It is the only way
profiles compose, and the order is fixed because it is the whole of the
model rather than a parameter:

    Base is what every command needs. Loader is what that is on macOS today.

    Grants are what this command needs, added to Base. Adding widens, so the
    result is only as narrow as the loosest grant, and a grant cannot be
    trusted to confine anything by itself.

    Bounds are what no command may exceed, applied last. Clamping cannot
    widen, so a bound holds whatever the grants asked for - which is what makes
    it the part of a policy that does not depend on a grant being right.

Withheld paths accumulate throughout, in Base, Grants and Bounds alike:
nothing in a composition can hand back a path that any of its inputs
withheld.

A bound given as a Grant would simply be another thing being added up,
and a grant given as a Bound would narrow everything else to itself.
Neither is expressible here, which is the reason this type exists rather
than exported merge and intersect operations.

### Methods

```go
func (c Composition) Profile() (Profile, error)
```
Profile returns the composed profile, resolved and validated. Each input is
prepared exactly once, and an error names the input it came from.


```go
func (c Composition) SBPL() (string, error)
```
SBPL returns the composed profile rendered for Apply or Exec.




### Type Endpoint
```go
type Endpoint struct {
	// Host must be LocalhostHost or a loopback address, which is normalized to
	// LocalhostHost when the endpoint is rendered.
	Host string
	// Port must be in 1-65535.
	Port int
}
```
Endpoint is a destination outbound connections may be made to.

Only the loopback interface can be named: that is what confining a process
to a local proxy needs, and it is the form measured to work. Widening this
is not a matter of rendering a different string - it needs a decision about
what a remote filter can express that the kernel will enforce, since the
kernel matches connections rather than the names a configuration used.
An endpoint naming anything else is refused by Validate rather than rendered
into a rule that would not match.

### Functions

```go
func Loopback(ports ...int) []Endpoint
```
Loopback returns an endpoint per port on the loopback interface.



### Methods

```go
func (e Endpoint) String() string
```
String renders the endpoint as host:port.


```go
func (e Endpoint) Validate() error
```
Validate reports whether the endpoint can be written into a profile. As with
MachSet.Validate it is for a caller that wants the error where the endpoint
was given.




### Type MachSet
```go
type MachSet struct {
	// All permits every lookup, and should be replaced by an explicit list in
	// any profile that is relied upon.
	//
	// It is not needed to start a program. A (deny default) profile with no
	// mach-lookup rule at all was measured to exec /bin/echo, a Go binary, a
	// cgo Go binary, /bin/sh, git, make, python3 and openssl; see Loader. What
	// needs services is what a command does once it is running, which is for
	// that command's own grant to name.
	//
	// Names are ignored when it is set, and a set with All is the permissive
	// side of a clamp: clamping with it narrows nothing.
	All bool
	// Names are the global names that may be looked up, e.g.
	// com.apple.system.notification_center.
	Names []string
}
```
MachSet is the set of Mach services a profile permits lookups of. Mach is
the way a confined process reaches the rest of the system, and a service
does work on its caller's behalf that the caller's own rules say nothing
about, so this is the field to be most careful with.

It is not, by itself, a way out of a (deny default) profile. The route
usually cited - reach LaunchServices, have a URL opened in a browser,
and so send data out without touching a socket - needs the lsopen operation
as well, which such a profile does not grant and this package never emits.
Apple's own profiles grant (allow lsopen) separately from their mach-lookup
lists, which is what one would expect of an operation that is not implied
by reaching the service. What a broad grant is, then, is a wide and
unmeasured surface, where what holds is a check inside each service rather
than anything in the profile. That is reason enough to replace All with an
explicit list in any profile that is relied upon.

### Methods

```go
func (m MachSet) Validate() error
```
Validate reports whether every name in the set can be written into a
profile. It is for a caller holding a set it did not build, such as one
compiling a configuration, that wants the error where the name was given
rather than when a profile is rendered.




### Type Path
```go
type Path struct {
	Path    string
	Subtree bool
	// contains filtered or unexported fields
}
```
Path is a filesystem filter: a single file when Subtree is false,
and a directory with everything at or below it when Subtree is true.
They correspond to the SBPL literal and subpath filters respectively.


### Type PathSet
```go
type PathSet []Path
```
PathSet is a set of filesystem filters. The zero value grants nothing,
which is what makes an omitted field in a Profile a denial rather than an
oversight.

### Functions

```go
func Literal(paths ...string) PathSet
```
Literal returns a PathSet matching each of paths exactly.


```go
func Subtree(paths ...string) PathSet
```
Subtree returns a PathSet matching each of paths and everything below it.



### Methods

```go
func (s PathSet) Covers(path string) (bool, error)
```
Covers reports whether s matches path. The path is resolved first, as a rule
in a profile is, so that the answer is about the file rather than about the
spelling.

It answers what a set would permit, which is not the same question as
what the kernel will permit under a rendered profile: a profile grants and
withholds in several dimensions and the rules interact. Use it to explain
a policy, not to predict an outcome - the only thing that does that is
attempting the operation in a process the profile has been applied to.


```go
func (s PathSet) Normalize() (PathSet, error)
```
Normalize returns the set with every path resolved, every path that another
entry already covers removed, and the remainder in a deterministic order.
It reports an error for a path that is relative or cannot be written into a
profile.

Resolving is not a tidiness measure. Seatbelt matches the resolved path,
and on macOS /tmp, /var and /etc are all links into /private, so a rule
naming /tmp/x matches nothing at all - not even an access through /tmp/x.
That is among the easiest ways to write a profile that appears to grant
something and does not: the rule is accepted, and every access it was meant
to permit fails with EPERM.

Resolving the rule is only half of it, because the path a process uses is
matched as the process spells it. Reaching /private/tmp/x through /tmp/x
also requires traversing the link at /tmp, which is a metadata read on
the link itself and not covered by any rule about the file. Both halves
are emitted by Profile.SBPL, which is why the original spelling is kept
alongside the resolved one.

Profile.SBPL and Composition.Profile normalize what they are given,
so a profile never needs this. It is exported for a caller that holds a set
apart from a profile - one compiling a configuration, say - and wants a bad
path reported where it was written, and the set it keeps thereafter to be
the resolved one, since that is what Covers answers about.




### Type Profile
```go
type Profile struct {
	// Read, Write and Exec are the dimensions of filesystem access. Read also
	// permits mapping a file as executable, which is needed for any library
	// the process loads.
	//
	// Exec must name every binary the process will reach, including the ones
	// it reaches indirectly: /bin/sh re-execs itself as /bin/bash, and git
	// runs helpers such as git-remote-https, so an Exec set naming only the
	// command the caller asked for will fail in ways that do not look like a
	// policy decision.
	Read  Access
	Write Access
	Exec  Access

	// MachLookup is the set of Mach services that may be looked up.
	MachLookup MachSet

	// Outbound are the destinations outbound connections may be made to.
	// Everything else about the network is denied, including name resolution,
	// so a process confined to a proxy this way has to let the proxy resolve
	// names for it.
	Outbound []Endpoint

	// Signal is the set of processes this profile permits signalling. See
	// Signals: the zero value permits none of them, and signals to the process
	// itself are permitted whatever it says.
	Signal Signals

	// Fork permits process-fork, ProcessInfo permits reading process
	// information, SysctlRead permits sysctl reads and POSIXShmRead permits
	// reading POSIX shared memory.
	//
	// Only SysctlRead was measured to be needed to start a binary, and only by
	// the Go runtime, which cannot determine the system page size without it
	// and dies before main. /bin/sh, /bin/echo and python3 start with all four
	// denied.
	//
	// Fork is what gates child processes: with process-fork denied, fork and
	// posix_spawn fail with EPERM, which is where os/exec fails. It does not
	// gate new code entering this process - a confined process with Exec but
	// not Fork was measured to replace itself with another image through
	// execve - so a profile that is meant to prevent a command running another
	// program has to deny both, and Exec is the one that can name paths.
	Fork         bool
	ProcessInfo  bool
	SysctlRead   bool
	POSIXShmRead bool

	// Stdio permits reading, writing and ioctls on the device nodes a program
	// expects to have: /dev/null, /dev/zero, /dev/urandom, /dev/tty,
	// /dev/stdout, /dev/stderr and /dev/dtracehelper.
	Stdio bool
}
```
Profile is a seatbelt policy. Everything not granted by a field is denied:
the rendered profile denies by default, so the zero Profile permits nothing
at all and is not a profile any process can run under.

A Profile is deliberately not a general SBPL writer. It covers the
operations needed to confine a command, in a form where two profiles can
be combined with a defined result, which arbitrary SBPL cannot be: SBPL
rules are last-match-wins, so appending one profile's rules to another's
widens the first in ways that are not apparent from either. Policies that
need something outside this model can be written as SBPL and given to Apply
directly, at the cost of that guarantee.

Profiles are combined with Composition, which is the only way they compose.
A Profile written by hand needs no preparation: SBPL and Composition both
resolve and validate what they are given.

### Functions

```go
func Loader() Profile
```
Loader returns the profile a dynamically linked macOS binary was measured to
need in order to reach its own first instruction, and nothing else: no exec,
no writes, no network, no Mach lookups, no stdio devices and no process
capabilities beyond the one below. It is what belongs in a Composition's
Base; what a command may then do is a Grant, and what no command may exceed
is a Bound.

It is one field, which is surprising enough to be worth saying why.

SysctlRead is needed by any runtime that asks the kernel for the page
size before it reaches main, which is both of the ones measured here.
Go dies with "failed to get system page size"; Rust dies in its stack-guard
setup with "failed to allocate a guard page: Invalid argument", then aborts.
/bin/echo and /bin/sh start with it denied. It is granted here because its
absence is invisible in a C program and fatal in a Go or Rust one.

Nothing else is needed, and the measurements are worth stating because each
one is a grant somebody would otherwise add:

The loader needs no read rule for the system libraries. Everything under
/usr/lib and /System/Library that a normal binary links comes from the dyld
shared cache, which the kernel maps at exec time rather than the process
reading it, and no file rule governs that. A binary linking a library from
anywhere else - /opt/homebrew, a bundled framework - does need its path
granted to Read, since that one is read from disk.

The loader needs no read rule for the binary itself. process-exec on the
path covers reading and mapping the main image.

The loader needs no Mach lookups. This was the most surprising of them:
a process confined by (deny default) with no mach-lookup rule at all execs
/bin/echo, a Go binary, a cgo Go binary and /bin/sh, and gets git, make,
python3 and openssl far enough to produce their own output. Mach services
are needed by what a command does, not by how it starts, which matters
because an unrestricted MachSet is the widest grant this package can emit;
see MachSet.

It needs no Fork, ProcessInfo, POSIXShmRead, Signal or Stdio either. Those
are capabilities a command may want - anything that spawns a child needs
Fork, anything that opens /dev/tty needs Stdio - and wanting them is for the
command's own grant to say.

The one filesystem rule the loader does need, a data read of the root
directory, is not here because it is not a decision: Profile.SBPL emits it
for any profile granting reads or exec. Without it a confined exec dies with
SIGABRT before producing any output. See writeFilesystem.

Measured on macOS 27.2.1 (Darwin 27.2.0, arm64), by applying a profile and
exec'ing the binary, which is the shape every caller of this package uses.



### Methods

```go
func (p Profile) SBPL() (string, error)
```
SBPL renders the profile as a sandbox profile language policy, ready to be
given to Apply or Exec. The output is deterministic, so that two profiles
granting the same thing render identically and a profile can be compared,
logged or recorded as the record of what a command was allowed to do.




### Type Signals
```go
type Signals int
```
Signals is the set of processes a profile permits signalling, named by their
relationship to the confined process, which is the only frame of reference a
profile has.

Signals to the process itself are permitted whatever this says, including
by NoSignals. That is the kernel's behaviour rather than a choice made here:
measured under (deny default) with no signal rule at all, a process can
signal itself, which is why a Go program's runtime works under a profile
that grants no signals. There is no way to withhold it.

The values form a chain - none within group within all - so that a
composition has a value to compose to: widening takes the larger and
clamping the smaller, and neither can produce something that is not one of
them. Seatbelt also filters by (target children), by (target same-sandbox)
and by (signal-number N), all measured to be enforced, and none of them
is modelled here: children and process groups cut across each other, so a
set of them has no single value to compose to and no exact intersection.
A policy needing one can render SBPL itself and pass it to Apply.

(target self) is accepted by the profile compiler and grants nothing beyond
what is already permitted. (target others) is also accepted and was measured
to grant nothing at all, so neither is useful and neither is modelled.

### Constants
### NoSignals, GroupSignals, AllSignals
```go
const (
	// NoSignals permits signalling nothing, which is the zero value. Signals to
	// the process itself remain permitted; see Signals.
	NoSignals Signals = iota
	// GroupSignals permits signalling the processes in the confined process's
	// own process group. Measured: a child in the same group is permitted, a
	// child the process put in a new group of its own is not, and neither is a
	// process outside the group. It renders (allow signal (target pgrp)).
	GroupSignals
	// AllSignals permits signalling any process, which renders an unfiltered
	// (allow signal). Ordinary POSIX credential checks still apply underneath:
	// signalling pid 1 was measured to stay denied even under this.
	AllSignals
)
```



### Methods

```go
func (s Signals) String() string
```
String returns the value as it appears in diagnostics.








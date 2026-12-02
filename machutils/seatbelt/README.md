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

Three properties of the mechanism shape every use of this package, and all
three were measured rather than assumed. See sandbox.md in the root of this
repository for the measurements and for the design they lead to.

First, a profile is applied once per process. It is inherited by children
and survives exec, but a process that is already sandboxed cannot apply a
second profile at all: [Apply] fails with EPERM, whether the second profile
would widen or narrow what the first allows. A policy therefore cannot be
tightened from inside the sandbox, by a shim, a wrapper or anything else.
Composition has to happen before the process starts, which is what [Profile]
and its [Profile.Merge] and [Profile.Intersect] operations are for.

Second, a profile that denies by default blocks name resolution, so a
process confined to a local proxy cannot resolve hostnames and must leave
that to the proxy.

Third, and least obviously: a profile applied before exec has to satisfy
the dynamic loader of the image that is about to replace the process,
which needs considerably more than an already running process does.
A profile that a running process applies to itself can be far tighter than
one it can exec under. [Baseline] grants what was measured to be enough to
exec a dynamically linked binary, and is deliberately broad.

The ways a profile can be wrong without saying so deserve their own warning,
because all of them end in EPERM with nothing to attribute it to, and two
of them abort the command during exec before it can produce any output:
seatbelt matches paths as the process spells them and as the rule spells
them, so a rule has to name the resolved path while the links leading to
it have to be separately traversable; resolving a path reads the metadata
of every directory on the way to it; and scoping reads by path requires
permitting a read of the root directory itself. [Profile.SBPL] emits the
rules all three need, which is the main reason to build a profile with
[Profile] rather than write one by hand and pass it to [Apply]. §2.6 and
§2.7 of sandbox.md have the measurements.

Seatbelt is containment for a cooperative but untrusted process, not
isolation. Note in particular that denying network access is not by itself
containment of egress: reachable Mach services will do network-adjacent
work on a process's behalf, and opening a URL through LaunchServices sends
data out through a browser without the confined process touching a socket.
A profile that matters should name the Mach services it allows rather than
setting [MachSet.All].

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
ErrCgoDisabled = errors.New("cgo is required to apply or check a seatbelt profile")

```
ErrCgoDisabled is returned when a profile is applied or checked in
an environment where cgo is disabled. The sandbox is reached through
libsandbox, for which no syscall wrapper is available.

### ErrCheckFailed
```go
ErrCheckFailed = errors.New("the seatbelt policy check could not be made")

```
ErrCheckFailed is returned when a policy check cannot be made, as opposed
to being made and reporting that the operation is not permitted. Checking
process-exec against a path is one such case: the kernel rejects it with
EINVAL.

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

### ErrUnsupportedPlatform
```go
ErrUnsupportedPlatform = errors.New("seatbelt profiles can only be applied on macOS")

```
ErrUnsupportedPlatform is returned when a profile is applied or checked on
a platform that has no seatbelt. Profiles can still be built and rendered
anywhere, which is what allows them to be unit tested off a macOS host.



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
remember. Check answers the related but different question of whether a
particular operation is currently permitted.

The practical consequence is that a policy per command invocation means a
process per command invocation. See Exec.

### Func Check
```go
func Check(pid int, op Operation, path string) (bool, error)
```
Check reports whether op is currently permitted for the process pid,
which may be 0 for the running process.

It is worth less than it appears and should not be the only thing a profile
is verified with. Read operations were measured to be answered correctly
under both a deny-default and an allow-default profile. Under a deny-default
profile, writes and outbound connections were not: file-write-data,
file-write-create and network-outbound are all reported as permitted where
the kernel in fact refuses them. The same checks are answered correctly
by a profile that allows by default and denies the operation explicitly,
which suggests the check consults the rules rather than the default,
but that is a guess and not the measurement.

The reliable way to establish what a profile permits is to attempt the
operation in a process confined by it and look at the errno, which is what
this package's own tests do.

path is the path op applies to, or empty for an operation that is not
filtered by one. It is resolved before the kernel is asked, as a rule in
a profile is, so that the answer is about the file rather than about the
spelling: the kernel is given an unresolved path verbatim and answers
something that reflects neither the policy nor what would happen.

Two limitations are worth knowing, both measured rather than documented by
Apple:

A path that does not exist is reported as not permitted, whatever the policy
says, so a check of somewhere a file is about to be created has to name a
directory that is there. This is the difference between Check and attempting
the operation, and the reason a test cannot use Check alone.

process-exec cannot be checked against a path at all: the kernel rejects
it with EINVAL, which is returned here as an error wrapping ErrCheckFailed
rather than as a denial.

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
the command itself, which needs more than an already running process does.
Baseline documents what was measured to be enough.



## Types
### Type MachSet
```go
type MachSet struct {
	// All permits every lookup. It is what is needed to exec a dynamically
	// linked binary today, see Baseline, and it should be replaced by an
	// explicit list in any profile that is relied upon.
	All bool
	// Names are the global names that may be looked up, e.g.
	// com.apple.system.notification_center.
	Names []string
}
```
MachSet is the set of Mach services a profile permits lookups of. Mach is
the way a confined process reaches the rest of the system, so this is the
field that decides whether a profile is containment or decoration: a process
that can reach LaunchServices can have a URL opened in a browser, and so can
send data out regardless of what the profile says about the network.

### Methods

```go
func (m MachSet) Intersect(n MachSet) MachSet
```
Intersect returns a set permitting only the lookups both sets permit.
Both sets must be normalized.


```go
func (m MachSet) Merge(n MachSet) MachSet
```
Merge returns a set permitting every lookup either set permits. Both sets
must be normalized.


```go
func (m MachSet) Normalize() (MachSet, error)
```
Normalize returns the set with its names sorted and deduplicated,
and reports an error for any name that cannot be written into a profile.
Names are dropped when All is set, since they add nothing.




### Type Operation
```go
type Operation string
```
Operation names a seatbelt operation, as it is spelled in a profile,
for use with Check. The set below is not the whole of SBPL's vocabulary,
just the operations worth asking about from here; Check will pass any name
through to the kernel.

### Constants
### OpFileReadData, OpFileReadMeta, OpFileWriteData, OpFileWriteCreate, OpFileWriteUnlink
```go
const (
	OpFileReadData    Operation = "file-read-data"
	OpFileReadMeta    Operation = "file-read-metadata"
	OpFileWriteData   Operation = "file-write-data"
	OpFileWriteCreate Operation = "file-write-create"
	OpFileWriteUnlink Operation = "file-write-unlink"
)
```
Operations that can be checked against a path.

### OpNetworkOutbound, OpProcessFork, OpSysctlRead
```go
const (
	OpNetworkOutbound Operation = "network-outbound"
	OpProcessFork     Operation = "process-fork"
	OpSysctlRead      Operation = "sysctl-read"
)
```
Operations that are checked without a path.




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
func Everything() PathSet
```
Everything returns a PathSet matching the whole filesystem. It is useful
as the permissive side of an intersection, and as a starting point to be
narrowed; it is not a reasonable grant in a profile that is relied upon.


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
func (s PathSet) Intersect(t PathSet) PathSet
```
Intersect returns the entries matched by both sets, which is to say a set
that grants no more than either of them. Both sets must be normalized.

Where one entry covers the other, the narrower of the two survives:
a subtree intersected with a path inside it yields the inner path, and
disjoint entries yield nothing.


```go
func (s PathSet) Merge(t PathSet) PathSet
```
Merge returns the entries matched by either set, which is to say a set that
grants at least as much as each of them. Both sets must be normalized.


```go
func (s PathSet) Normalize() (PathSet, error)
```
Normalize returns the set with every path resolved, entries that are already
covered by another entry removed, and the remainder in a deterministic
order. Sets must be normalized before they are compared, merged or
intersected, so that two sets naming the same paths by different routes
behave alike. Profile.Normalize does this for a whole profile.




### Type Profile
```go
type Profile struct {
	// Read, Write and Exec are the paths that may be read, written and
	// executed. Read also permits mapping a file as executable, which is
	// needed for any library the process loads.
	//
	// Exec must name every binary the process will reach, including the ones
	// it reaches indirectly: /bin/sh re-execs itself as /bin/bash, and git
	// runs helpers such as git-remote-https, so an Exec set naming only the
	// command the caller asked for will fail in ways that do not look like a
	// policy decision.
	Read  PathSet
	Write PathSet
	Exec  PathSet

	// MachLookup is the set of Mach services that may be looked up.
	MachLookup MachSet

	// LoopbackTCP are the ports on 127.0.0.1 that outbound connections may be
	// made to. Everything else about the network is denied, including name
	// resolution, so a process confined to a proxy this way has to let the
	// proxy resolve names for it.
	LoopbackTCP []int

	// Fork permits process-fork, Signal permits signalling, ProcessInfo
	// permits reading process information, SysctlRead permits sysctl reads and
	// POSIXShmRead permits reading POSIX shared memory. All five are needed to
	// start a dynamically linked binary. None is restricted by target, so
	// Signal and ProcessInfo apply to processes other than this one.
	Fork         bool
	Signal       bool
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

### Functions

```go
func Baseline() Profile
```
Baseline returns a profile granting what a dynamically linked macOS binary
was measured to need in order to start at all, and nothing else: no writes,
no exec and no network.

Its reads and Mach lookups are unrestricted, which is too broad for a
profile that is relied upon. It is a starting point for one, not an example
of one: merge in what a command needs, then clamp the result to an outer
bound with Intersect, and narrow the reads to the directories the command
actually loads from. Mach lookups deserve the same treatment and are the
more important of the two, since a reachable service will act on the
process's behalf; see MachSet.

Reads can be scoped by path - Profile.SBPL handles the rules that makes
necessary - at the cost of having to know what the command loads.

A process that applies a profile to itself and does not exec needs much less
than this, and can be confined much more tightly.



### Methods

```go
func (p Profile) Intersect(q Profile) (Profile, error)
```
Intersect returns a profile granting only what both profiles grant. It
cannot widen either input, which is what makes it usable as an outer bound:
whatever a per-command policy asks for, the result grants nothing the bound
does not.

It is not a substitute for the kernel composing two profiles, which it will
not do - a profile can only be applied once per process. The intersection
is computed here so that a single profile, already narrowed, is what the
process applies.


```go
func (p Profile) Merge(q Profile) (Profile, error)
```
Merge returns a profile granting everything either profile grants. It is
how a profile is assembled: a baseline merged with what one command needs.
Note the direction - this widens, and the result is only as safe as the
loosest of its inputs, so an outer bound belongs in an Intersect afterwards
rather than in one of the inputs here.


```go
func (p Profile) Normalize() (Profile, error)
```
Normalize returns the profile with its path sets and Mach names normalized,
its ports sorted and deduplicated, and every value validated. SBPL does this
for itself, so it is only needed before Merge or Intersect, which rely on
their inputs being normalized.


```go
func (p Profile) SBPL() (string, error)
```
SBPL renders the profile as a sandbox profile language policy, ready to be
given to Apply or Exec. The output is deterministic, so that two profiles
granting the same thing render identically and a profile can be compared,
logged or recorded as the record of what a command was allowed to do.








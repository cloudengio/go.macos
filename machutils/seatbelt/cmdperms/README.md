# Package [cloudeng.io/macos/machutils/seatbelt/cmdperms](https://pkg.go.dev/cloudeng.io/macos/machutils/seatbelt/cmdperms?tab=doc)

```go
import cloudeng.io/macos/machutils/seatbelt/cmdperms
```

Package cmdperms implements the cloudeng.io/cmdutil/permissions permission
functions for macOS seatbelt, compiling each one to the SBPL fragment that
enforces it.

It provides two things:

  - every function in [permissions.EssentialFuncs] that is not built
    in to the permissions package itself: net_connect and signal, plus
    seatbelt implementations of read_regex, write_regex, exec_regex (and
    via them read_glob, write_glob, exec_glob and the read_write_glob and
    read_write_regex shorthands, which the permissions package expands),
    and action ahead of [permissions.DefaultRegistry] so they render as SBPL
    rules. [Compile] also exposes named allow actions to use('action-name')
    and enforces that subcommands permitted via action(...) run with the
    same permissions as the parent.
  - the functions implied by what cloudeng.io/macos/machutils/seatbelt/sbpl
    can express but the essential vocabulary does not name: mach_lookup and
    process. Mach is a macOS mechanism with no counterpart elsewhere, and
    process control is described differently by every mechanism that has it,
    so a configuration using either is naming the platform it needs.

# What a permission compiles to

Each permission renders SBPL text through the sbpl package rather than
mutating a profile value. [Fragment] is the interface they all satisfy:
Allow returns the rules permitting what the permission names,
Deny the rules withholding it. Both return rules only, with no preamble,
so the results compose in the order a caller emits them and are assembled by
[sbpl.Compose].

Rendering through one package means the rules are written and reviewed in
one place, and that this package holds no SBPL text of its own.

# What is refused rather than approximated

A permission function says something a configuration author meant. Where
SBPL cannot carry it, the configuration is refused with [ErrCannotEnforce]
when it is compiled, rather than enforced as something narrower or wider. A
rule quietly narrowed confines less than it says; one quietly widened grants
what was never written. Neither is worth the convenience, because the whole
value of a configuration is that reading it tells you what a command can do.

# Usage

This package is where everything to do with the permissions package lives:
[Compile] wires the registries a seatbelt policy needs, [Eval] matches
a request against a compiled policy and renders the profile for it,
and [SBPL] renders a decision on its own. [Registry] is the registry itself,
for a caller assembling its own set.

    pol, err := cmdperms.Compile(ctx, cfg)
    profile, dec, err := cmdperms.Eval(ctx, pol, argv, os.Environ())

cloudeng.io/macos/machutils/seatbelt wraps those two in a Matcher and adds
running the command, and is what a caller starting from a configuration
wants.

## Constants
### CapFork, CapRuntime, CapStdio
```go
const (
	// CapFork permits process-fork: creating a child process at all.
	CapFork = "fork"
	// CapRuntime permits the sysctl, shared-memory and self-introspection
	// reads that language runtimes make before main. Without it a Go command
	// dies reporting "failed to get system page size" and a Rust one "failed
	// to allocate a guard page", both before reaching their own code.
	CapRuntime = "runtime"
	// CapStdio permits the standard device nodes a command-line program
	// expects: /dev/null, /dev/zero, /dev/urandom, /dev/tty, /dev/stdout,
	// /dev/stderr and /dev/dtracehelper.
	CapStdio = "stdio"
)
```
The capabilities accepted by the process permission function.

None of them is needed to start a binary - the loader fragment grants none
- so a configuration naming one is asking for something the command itself
does.

CapFork is the one that decides whether a command can run another program
at all, so a configuration naming it is granting more than it may look like.
Note that fork alone starts nothing: a profile also has to name the
executable, through exec_glob or exec_regex.

The set is coarser than the SBPL operations behind it, because the fragments
are what this package can emit and they are bundles. CapRuntime covers
sysctl-read, ipc-posix-shm-read* and self-targeted process-info* together;
CapStdio covers reads, writes and ioctls on seven device nodes. Offering
a name per operation would describe a granularity that nothing here can
deliver, which is worse than naming the bundle.

Signalling is not among them. It is governed by the essential signal
function, which names the processes a command may signal rather than
granting the operation outright. Two ways to say the same thing would differ
the moment one of them gained a target.

### FuncMachLookup
```go
const FuncMachLookup = "mach_lookup"
```
FuncMachLookup is the name of the Mach service lookup permission function.

It is specific to seatbelt rather than part of the essential vocabulary,
because Mach is a macOS mechanism with no counterpart elsewhere.
A configuration using it is naming the platform it needs, which is the right
outcome: a dimension only one platform can express would be silently ignored
everywhere else if it were essential.

### FuncProcess
```go
const FuncProcess = "process"
```
FuncProcess is the name of the process capability permission function.

It is specific to seatbelt rather than part of the essential vocabulary,
because process control is described differently by every mechanism that has
it, and no two would agree on what a capability name meant.

### KindMach
```go
const KindMach = "seatbelt.mach-lookup"
```
KindMach is the kind of a Mach lookup permission.

### KindProcess
```go
const KindProcess = "seatbelt.process"
```
KindProcess is the kind of a process capability permission.



## Variables
### ErrCannotEnforce, ErrCannotWithhold, ErrUnknownCapability, ErrNoArguments, ErrNotAllowed, ErrNoCommand
```go
// ErrCannotEnforce is returned for a permission whose argument says more
// than SBPL can express: outbound access to a host that is not the
// loopback interface, for instance.
//
// It is an error rather than a narrowing because a configuration is only
// portable if what it names is either enforced as written or refused.
//
// net_connect refuses any target that is not a named TCP port on the
// loopback interface, because the host part of an SBPL network address can
// only be written as * or localhost and there are no port ranges.
ErrCannotEnforce = errors.New("permission cannot be enforced by an SBPL profile")
// ErrCannotWithhold is returned for a permission written with the ! form
// that SBPL has no way to express as an exclusion. A profile can withhold
// a path from what it grants, but it cannot grant every Mach service
// except one, or every port except one: those dimensions are allow-lists
// with nothing to subtract from.
//
// It is an error rather than a warning because the alternative is a
// configuration that states a restriction and a profile that does not
// carry it, which is the one outcome worth refusing to produce.
ErrCannotWithhold = errors.New("permission cannot be withheld by an SBPL profile")
// ErrUnknownCapability is returned for a process capability that is not
// one of those listed by Capabilities.
//
// Granting nothing for a misspelled capability would produce a profile
// that aborts the command during exec with no output and nothing to
// attribute it to, so the name is checked when the configuration is
// compiled.
ErrUnknownCapability = errors.New("unknown process capability")
// ErrNoArguments is returned by a permission function called with no
// arguments, which never means what it would have to mean to be useful:
// read_regex() names no pattern, process() names no capability.
ErrNoArguments = errors.New("at least one argument is required")
// ErrNotAllowed is returned by [Eval] for a request the configuration
// denies, since there is no profile for a command that is not permitted to
// run at all. A caller that treated a denial as a profile would run the
// command confined rather than not running it.
ErrNotAllowed = errors.New("the request is not allowed")
// ErrNoCommand is returned by [Eval] and [SBPL] when the request or
// decision carries an empty Argv.
ErrNoCommand = errors.New("the request names no command")

```



## Functions
### Func Capabilities
```go
func Capabilities() []string
```
Capabilities returns the capability names the process permission function
accepts.

### Func Check
```go
func Check(ctx context.Context, pol *permissions.Policy, argv, environ []string) (*permissions.Decision, error)
```
Check matches argv against pol and returns the decision, as [Eval] does,
without rendering a profile. It is for a caller that has to act on the
decision before the profile can be rendered - starting a proxy for the
network ACLs the decision carries, say - and that then calls [Profile].

The returned decision is non-nil whenever pol produced one, including for
a command that was refused: the error is [ErrNotAllowed] and the decision
carries the reason.

### Func Compile
```go
func Compile(ctx context.Context, cfg *permissions.Config, extra ...*permissions.Registry) (*permissions.Policy, error)
```
Compile compiles cfg against the registries a seatbelt policy needs:
[Registry] first (so seatbelt handles read_regex and write_regex,
and via them read_glob, write_glob and the read_write shorthands), followed
by [permissions.DefaultRegistry] for the action and environment functions,
plus any extra a caller has of its own.

### Func CompileScoped
```go
func CompileScoped(ctx context.Context, cfg *permissions.Config, scope Scope, extra ...*permissions.Registry) (*permissions.Policy, error)
```
CompileScoped compiles cfg with optional [Scope] filtering applied after
validating use(...) and action(...) references against the full config.

### Func Eval
```go
func Eval(ctx context.Context, pol *permissions.Policy, argv, environ []string) (string, *permissions.Decision, error)
```
Eval matches argv against pol and returns the SBPL the command should run
under, together with the decision that produced it.

argv must be non-empty, since there is no profile without a command binary.
A command the configuration does not allow returns [ErrNotAllowed] with the
decision's own reason, since there is no profile for a command that may not
run at all.

environ is what the configuration's environment filters are applied
to. What the command should actually be given is the returned
[permissions.Decision.Env], which is what those filters made of it: using
anything else discards half of what the configuration said, since one file
governs both the kernel policy and the environment.

### Func Profile
```go
func Profile(argv []string, dec *permissions.Decision, extraAllowFragments ...string) (string, error)
```
Profile renders dec as a complete profile for a command whose binary is
argv[0]: the loader fragment first, then what each granted permission
renders, then any extraAllowFragments, then what each withheld permission
does.

The order is what makes a profile safe to build out of parts. SBPL is
last-match-wins, so an exclusion is only an exclusion if nothing after it
says otherwise, and every grant has to precede every withholding. The loader
comes first because it grants the least and anything after it may narrow
what it allowed. extraAllowFragments sit with the grants for that reason,
and are emitted verbatim: nothing here validates them, so a caller passing a
hand-written fragment is responsible for what it says.

Prefer this to [SBPL] when argv is already to hand. [permissions.Decision]'s
accessors are single-use, and SBPL spends the one read of Argv that a caller
may still need.

### Func Registry
```go
func Registry() *permissions.Registry
```
Registry returns the seatbelt permission functions.

It is for a caller assembling its own set of registries. [Compile] does the
usual thing with it - adds [permissions.DefaultRegistry], which holds the
essential action and environment functions, and compiles - and most callers
want that instead.

### Func SBPL
```go
func SBPL(dec *permissions.Decision, extraAllowFragments ...string) (string, error)
```
SBPL renders dec as [Profile] does, taking the command from the decision
itself.

It consumes dec.Argv, which [permissions.Decision] permits only once: a
caller that needs the command line as well must read it before calling this,
or call [Profile] instead.



## Types
### Type Fragment
```go
type Fragment interface {
	permissions.Permission

	// String renders the permission as the expression it was written as, for
	// diagnostics and for the record of what a command was granted.
	fmt.Stringer

	// Allow returns the SBPL rules permitting what this permission names.
	Allow() (string, error)

	// Deny returns the SBPL rules withholding what this permission names
	// from what the rules before it granted, or an error wrapping
	// ErrCannotWithhold for a dimension that cannot be subtracted from.
	//
	// SBPL is last-match-wins, so these rules are only an exclusion if nothing
	// after them says otherwise: a caller emits every Deny after every
	// Allow.
	Deny() (string, error)
}
```
Fragment is implemented by every permission this package compiles:
a permission that renders what it governs as SBPL rules.

It is what a caller uses to turn a [permissions.Decision] into a policy,
and the reason a permission from another registry in the same configuration
is passed over rather than misread. Recover them from a decision with
[permissions.AllowOf] and [permissions.DenyOf]:

    for _, p := range permissions.AllowOf[Fragment](dec) {
    	rules, err := p.Allow()
    	...
    }

Allow and Deny return rules only, with no (version 1) or (deny default)
preamble, in the form [sbpl.Compose] expects. They return an error
rather than rendering something approximate: see [ErrCannotEnforce] and
[ErrCannotWithhold] for the cases, each of which is a dimension SBPL cannot
describe rather than a malfunction.

Everything that can be checked without rendering - that a path is absolute
and representable, that a capability name exists, that a network target is
one a profile can carry - is checked when the configuration is compiled,
so a decision that reaches Allow has already had its arguments validated.


### Type Scope
```go
type Scope struct {
	// Action restricts matching to allow actions with this Name.
	Action string
	// ParentAction restricts matching to child allow actions permitted by
	// this named allow action's action(...) permissions.
	ParentAction string
}
```
Scope restricts which allow actions in a configuration are active when
compiling a policy. At most one of Action and ParentAction may be set.




## Examples
### [Example](https://pkg.go.dev/cloudeng.io/macos/machutils/seatbelt/cmdperms?tab=doc#example-)
Example shows the whole path from a configuration to an SBPL policy:
compile the configuration against this registry, decide on a command line,
then render each permission the decision carries.

Grants are emitted before exclusions because SBPL is last-match-wins: an
exclusion rendered first would be overridden by the grant that followed it.





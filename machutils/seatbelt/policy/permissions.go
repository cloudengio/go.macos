// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package policy

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/cmdutil/registry"
	"cloudeng.io/macos/machutils/seatbelt"
)

// The kinds of request and permission this package adds beyond the essential
// kinds defined by the permissions package. A permission is only ever
// evaluated against a request of its own kind, so the kind is what keeps a
// rule about one dimension from answering a question about another.
//
// Both are specific to seatbelt rather than part of the essential vocabulary:
// Mach is a macOS mechanism with no counterpart elsewhere, and process control
// is described differently by every mechanism that has it. The filesystem and
// outbound network dimensions use the essential kinds, so a configuration
// written in them says the same thing here as anywhere else.
const (
	KindMach    = "seatbelt.mach-lookup"
	KindProcess = "seatbelt.process"
)

// MachRequest asks whether the Mach service Name may be looked up.
type MachRequest struct{ Name string }

// Kind returns KindMach.
func (MachRequest) Kind() string { return KindMach }

// ProcessRequest asks whether the named process capability is permitted. The
// names are those listed by Capabilities.
type ProcessRequest struct{ Capability string }

// Kind returns KindProcess.
func (ProcessRequest) Kind() string { return KindProcess }

// contributor is implemented by every permission this package compiles. It is
// what Compose uses to turn a decision into a profile, and the reason a
// permission from another registry in the same configuration is passed over
// rather than misread.
type contributor interface {
	// String renders the permission as the expression it was written as.
	fmt.Stringer
	// grant adds what the permission permits to p.
	grant(p *seatbelt.Profile)
	// withhold removes what the permission names from what p grants, or
	// reports that this permission cannot be withheld.
	withhold(p *seatbelt.Profile) error
}

// FilePermission is the compiled form of the filesystem permission functions
// named by permissions.FileFuncs: a set of paths in one of the three
// filesystem dimensions.
type FilePermission struct {
	op    string
	fn    string
	args  []string
	paths seatbelt.PathSet
}

// Kind returns the kind of filesystem access this permission governs, which is
// one of permissions.KindFileRead, permissions.KindFileWrite or
// permissions.KindFileExec.
func (p *FilePermission) Kind() string { return p.op }

// Paths returns the normalized paths the permission names.
func (p *FilePermission) Paths() seatbelt.PathSet { return slices.Clone(p.paths) }

// String renders the permission as the expression it was written as.
func (p *FilePermission) String() string { return expr(p.fn, p.args) }

// Match reports whether req names a path this permission covers.
func (p *FilePermission) Match(_ context.Context, req permissions.Request) (bool, string, error) {
	r, ok := req.(permissions.FileRequest)
	if !ok || r.Op != p.op {
		return false, "", nil
	}
	covered, err := p.paths.Covers(r.Path)
	if err != nil || !covered {
		return false, "", err
	}
	return true, p.String(), nil
}

// dimension returns the part of prof this permission contributes to. Granting
// and withholding differ only in which of its two sets they add to, which is
// what makes a withheld path expressible in the same vocabulary as a granted
// one.
func (p *FilePermission) dimension(prof *seatbelt.Profile) *seatbelt.Access {
	switch p.op {
	case permissions.KindFileRead:
		return &prof.Read
	case permissions.KindFileWrite:
		return &prof.Write
	case permissions.KindFileExec:
		return &prof.Exec
	}
	return nil
}

func (p *FilePermission) grant(prof *seatbelt.Profile) {
	if access := p.dimension(prof); access != nil {
		access.Allow = append(access.Allow, p.paths...)
	}
}

func (p *FilePermission) withhold(prof *seatbelt.Profile) error {
	if access := p.dimension(prof); access != nil {
		access.Deny = append(access.Deny, p.paths...)
	}
	return nil
}

// MachPermission is the compiled form of mach_lookup.
type MachPermission struct{ names []string }

// Kind returns KindMach.
func (*MachPermission) Kind() string { return KindMach }

// Names returns the Mach service names the permission grants.
func (p *MachPermission) Names() []string { return slices.Clone(p.names) }

// String renders the permission as the expression it was written as.
func (p *MachPermission) String() string { return expr("mach_lookup", p.names) }

// Match reports whether req names one of the permitted services.
func (p *MachPermission) Match(_ context.Context, req permissions.Request) (bool, string, error) {
	r, ok := req.(MachRequest)
	if !ok || !slices.Contains(p.names, r.Name) {
		return false, "", nil
	}
	return true, p.String(), nil
}

func (p *MachPermission) grant(prof *seatbelt.Profile) {
	prof.MachLookup.Names = append(prof.MachLookup.Names, p.names...)
}

func (p *MachPermission) withhold(*seatbelt.Profile) error {
	return fmt.Errorf("%w: %v", ErrCannotWithhold, p)
}

// NetPermission is the compiled form of net_connect, the essential outbound
// network function.
//
// What it can enforce is narrower than what the function can say, and the
// difference is refused when the configuration is compiled rather than
// narrowed silently: a profile grants outbound TCP to named ports on the
// loopback interface and nothing else, because confining a process to a local
// proxy is what that is for. A target naming another host, another protocol or
// every port is rejected by newNetConnect, so a configuration either describes
// something this implementation enforces as written or says plainly that it
// does not.
type NetPermission struct {
	targets   []permissions.NetTarget
	endpoints []seatbelt.Endpoint
}

// Kind returns permissions.KindNetConnect.
func (*NetPermission) Kind() string { return permissions.KindNetConnect }

// Targets returns the connections the permission grants.
func (p *NetPermission) Targets() []permissions.NetTarget { return slices.Clone(p.targets) }

// Endpoints returns the destinations the permission grants, as a profile
// expresses them.
func (p *NetPermission) Endpoints() []seatbelt.Endpoint { return slices.Clone(p.endpoints) }

// String renders the permission as the expression it was written as.
func (p *NetPermission) String() string {
	args := make([]string, len(p.targets))
	for i, t := range p.targets {
		args[i] = t.String()
	}
	return expr(permissions.FuncNetConnect, args)
}

// Match reports whether req is a connection the profile this permission
// contributes to permits.
//
// It answers for the profile rather than for the targets as written, which
// differ in one way worth stating: a profile grants a port on the loopback
// interface as (remote tcp "localhost:PORT"), and the kernel applies that to
// the interface however the connection names it. So a target written as an
// address covers a connection to the same port by name, and the other way
// round, because that is what the kernel will do. Answering by target instead
// would report a restriction the profile does not carry.
func (p *NetPermission) Match(_ context.Context, req permissions.Request) (bool, string, error) {
	r, ok := req.(permissions.NetRequest)
	if !ok {
		return false, "", nil
	}
	if r.Network == permissions.NetUDP {
		return false, "", nil
	}
	if !(permissions.NetTarget{Host: r.Host}).IsLoopback() {
		return false, "", nil
	}
	for _, e := range p.endpoints {
		if e.Port == r.Port {
			return true, p.String(), nil
		}
	}
	return false, "", nil
}

func (p *NetPermission) grant(prof *seatbelt.Profile) {
	prof.Outbound = append(prof.Outbound, p.endpoints...)
}

func (p *NetPermission) withhold(*seatbelt.Profile) error {
	return fmt.Errorf("%w: %v", ErrCannotWithhold, p)
}

// The capabilities accepted by the process permission function. They are what
// seatbelt.Baseline grants, which is more than starting a binary requires; see
// [seatbelt.Profile] for which were measured to be needed and why the rest are
// granted anyway.
//
// CapFork is the one that decides whether a command can run another program at
// all, so a configuration naming it is granting more than it may look like.
//
// Signalling is not among them. It is governed by the essential signal
// function, which names the processes a command may signal rather than
// granting the operation outright; see [SignalPermission]. Two ways to say the
// same thing would differ the moment one of them gained a target.
const (
	CapFork         = "fork"
	CapProcessInfo  = "process_info"
	CapSysctlRead   = "sysctl_read"
	CapPOSIXShmRead = "posix_shm_read"
	CapStdio        = "stdio"
)

// Capabilities returns the capability names the process permission function
// accepts.
func Capabilities() []string {
	return []string{
		CapFork, CapProcessInfo, CapSysctlRead, CapPOSIXShmRead, CapStdio,
	}
}

// ProcessPermission is the compiled form of process.
type ProcessPermission struct{ caps []string }

// Kind returns KindProcess.
func (*ProcessPermission) Kind() string { return KindProcess }

// Capabilities returns the capabilities the permission grants.
func (p *ProcessPermission) Capabilities() []string { return slices.Clone(p.caps) }

// String renders the permission as the expression it was written as.
func (p *ProcessPermission) String() string { return expr("process", p.caps) }

// Match reports whether req names one of the permitted capabilities.
func (p *ProcessPermission) Match(_ context.Context, req permissions.Request) (bool, string, error) {
	r, ok := req.(ProcessRequest)
	if !ok || !slices.Contains(p.caps, r.Capability) {
		return false, "", nil
	}
	return true, p.String(), nil
}

func (p *ProcessPermission) grant(prof *seatbelt.Profile) {
	for _, c := range p.caps {
		switch c {
		case CapFork:
			prof.Fork = true
		case CapProcessInfo:
			prof.ProcessInfo = true
		case CapSysctlRead:
			prof.SysctlRead = true
		case CapPOSIXShmRead:
			prof.POSIXShmRead = true
		case CapStdio:
			prof.Stdio = true
		}
	}
}

func (p *ProcessPermission) withhold(*seatbelt.Profile) error {
	return fmt.Errorf("%w: %v", ErrCannotWithhold, p)
}

// expr renders a permission function call the way it is written in a
// configuration, for diagnostics and for the record of what a command was
// granted.
func expr(fn string, args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = "'" + a + "'"
	}
	return fn + "(" + strings.Join(quoted, ", ") + ")"
}

// fileFactory returns a factory for one of the canonical filesystem
// permission functions. Paths are normalized as they are compiled, so a path
// that cannot appear in a profile is an error in the configuration rather than
// a failure when the command is run.
func fileFactory(f permissions.EssentialFunc) registry.New[*FilePermission] {
	return func(_ context.Context, args ...any) (*FilePermission, error) {
		paths := registry.ConvertAnyArgs[string](args...)
		if len(paths) == 0 {
			return nil, fmt.Errorf("%v: %w", f.Name, ErrNoPaths)
		}
		set := seatbelt.Literal(paths...)
		if f.Subtree {
			set = seatbelt.Subtree(paths...)
		}
		normalized, err := set.Normalize()
		if err != nil {
			return nil, fmt.Errorf("%v: %w", f.Name, err)
		}
		return &FilePermission{op: f.Kind, fn: f.Name, args: paths, paths: normalized}, nil
	}
}

func newMach(_ context.Context, args ...any) (*MachPermission, error) {
	names := registry.ConvertAnyArgs[string](args...)
	if len(names) == 0 {
		return nil, fmt.Errorf("mach_lookup requires at least one service name")
	}
	// Validated by the same rules a profile applies, so that a name which
	// cannot be rendered is a configuration error rather than a failure to
	// apply the profile later.
	if err := (seatbelt.MachSet{Names: names}).Validate(); err != nil {
		return nil, fmt.Errorf("mach_lookup: %w", err)
	}
	return &MachPermission{names: names}, nil
}

// newNetConnect compiles net_connect, accepting only what a profile can
// actually enforce: outbound TCP to a named port on the loopback interface.
//
// Rejecting the rest is the point. A target this implementation cannot enforce
// has no reading that is safe to assume - narrowing it would confine less than
// the configuration says, widening it would grant more - so it is an error in
// the configuration, named as such when the configuration is compiled.
func newNetConnect(_ context.Context, args ...any) (*NetPermission, error) {
	raw := registry.ConvertAnyArgs[string](args...)
	if len(raw) == 0 {
		return nil, fmt.Errorf("%v requires at least one target", permissions.FuncNetConnect)
	}
	p := &NetPermission{}
	for _, s := range raw {
		t, err := permissions.ParseNetTarget(s)
		if err != nil {
			return nil, fmt.Errorf("%v: %w", permissions.FuncNetConnect, err)
		}
		switch {
		case !t.IsLoopback():
			return nil, fmt.Errorf("%v: %w: %v: a profile can confine egress to the loopback interface only",
				permissions.FuncNetConnect, ErrCannotEnforce, t)
		case t.Network == permissions.NetUDP:
			return nil, fmt.Errorf("%v: %w: %v: a profile can confine TCP only",
				permissions.FuncNetConnect, ErrCannotEnforce, t)
		case t.AnyPort():
			return nil, fmt.Errorf("%v: %w: %v: a profile names the ports it permits",
				permissions.FuncNetConnect, ErrCannotEnforce, t)
		}
		// Built in the form a profile expresses, and validated by the profile's
		// own rules, so that an endpoint which cannot be rendered is a
		// configuration error rather than a failure to apply the profile later.
		endpoint := seatbelt.Endpoint{Host: t.Host, Port: t.Port}
		if err := endpoint.Validate(); err != nil {
			return nil, fmt.Errorf("%v: %w", permissions.FuncNetConnect, err)
		}
		p.targets = append(p.targets, t)
		p.endpoints = append(p.endpoints, endpoint)
	}
	return p, nil
}

func newProcess(_ context.Context, args ...any) (*ProcessPermission, error) {
	caps := registry.ConvertAnyArgs[string](args...)
	if len(caps) == 0 {
		return nil, fmt.Errorf("process requires at least one of %v",
			strings.Join(Capabilities(), ", "))
	}
	for _, c := range caps {
		if !slices.Contains(Capabilities(), c) {
			// Granting nothing for a misspelled capability would produce a
			// profile that aborts the command during exec with no output and
			// nothing to attribute it to.
			return nil, fmt.Errorf("process: %w: %q: expected one of %v",
				ErrUnknownCapability, c, strings.Join(Capabilities(), ", "))
		}
	}
	return &ProcessPermission{caps: caps}, nil
}

// Registry returns a permissions registry holding the seatbelt permission
// functions: the essential functions a platform implementation is required to
// provide - the filesystem ones and net_connect - plus mach_lookup and
// process, which are specific to seatbelt. Pass it to Config.Compile alongside
// permissions.DefaultRegistry, which holds the essential action and
// environment functions:
//
//	pol, err := cfg.Compile(ctx, permissions.DefaultRegistry(), policy.Registry())
//
// Those two registries satisfy permissions.VerifyEssentialFuncs between them,
// which Config.Compile requires before it compiles anything.
func Registry() *permissions.Registry {
	reg := &permissions.Registry{}
	// Registered from the table rather than from a list of literals, so that
	// a function added to the essential vocabulary is either provided here or
	// fails this package's own tests.
	for _, f := range permissions.FileFuncs() {
		permissions.Register(reg, f.Name, fileFactory(f))
	}
	permissions.Register(reg, permissions.FuncNetConnect, newNetConnect)
	permissions.Register(reg, permissions.FuncSignal, newSignal)
	permissions.Register(reg, "mach_lookup", newMach)
	permissions.Register(reg, "process", newProcess)
	return reg
}

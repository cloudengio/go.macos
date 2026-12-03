// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package seatbelt

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Access is one dimension of filesystem access: the paths it grants, and the
// paths withheld from that grant.
//
// The two are not symmetrical and the asymmetry is the point. Allow is a grant
// and composes like one: widening a profile adds grants, clamping it to a
// bound keeps only what both permit. Deny is a restriction and composes only
// one way - restrictions accumulate, and neither widening nor clamping can
// remove one. See Composition.
//
// Withholding exists because the useful grant is almost always "this tree
// except a few things in it": a home directory without its credentials, a
// repository without its .git/hooks. Enumerating the rest of a tree instead is
// both unreadable and wrong the moment a directory is added to it. Deny
// narrows only the dimension it belongs to: a path withheld from Read is still
// writable unless Write withholds it too.
//
// SBPL rules are last-match-wins, which is what makes withholding expressible
// at all: Profile.SBPL emits every Deny after every Allow, so the Deny
// decides. It is also why Deny is a second set rather than a negative entry in
// the first - the rules have to be ordered, and a set has no order.
type Access struct {
	// Allow is the paths this dimension grants.
	Allow PathSet
	// Deny is the paths withheld from Allow. A path it names need not be one
	// Allow covers: withholding something already denied is harmless.
	Deny PathSet
}

// Everything returns access to the whole filesystem, withholding nothing. It
// is useful as the permissive side of a clamp, and as a starting point to be
// narrowed; it is not a reasonable grant in a profile that is relied upon.
func Everything() Access {
	return Access{Allow: Subtree("/")}
}

// normalize returns the access with both path sets normalized.
func (a Access) normalize() (Access, error) {
	var err error
	if a.Allow, err = a.Allow.Normalize(); err != nil {
		return Access{}, fmt.Errorf("allow: %w", err)
	}
	if a.Deny, err = a.Deny.Normalize(); err != nil {
		return Access{}, fmt.Errorf("deny: %w", err)
	}
	return a, nil
}

// widen returns access granting everything either grants and withholding
// everything either withholds. Both must be normalized.
func (a Access) widen(b Access) Access {
	return Access{Allow: a.Allow.merge(b.Allow), Deny: a.Deny.merge(b.Deny)}
}

// clamp returns access granting only what both grant, and withholding
// everything either withholds. Both must be normalized.
//
// The grants narrow and the restrictions still accumulate. Keeping only the
// restrictions both inputs named - the symmetrical-looking alternative - would
// lose one silently in the commonest composition there is: a bound withholds
// nothing in particular, so clamping with it would hand back every path the
// profile had withheld.
func (a Access) clamp(b Access) Access {
	return Access{Allow: a.Allow.intersect(b.Allow), Deny: a.Deny.merge(b.Deny)}
}

// MachSet is the set of Mach services a profile permits lookups of. Mach is
// the way a confined process reaches the rest of the system, and a service
// does work on its caller's behalf that the caller's own rules say nothing
// about, so this is the field to be most careful with.
//
// It is not, by itself, a way out of a (deny default) profile. The route
// usually cited - reach LaunchServices, have a URL opened in a browser, and so
// send data out without touching a socket - needs the lsopen operation as
// well, which such a profile does not grant and this package never emits.
// Apple's own profiles grant (allow lsopen) separately from their mach-lookup
// lists, which is what one would expect of an operation that is not implied by
// reaching the service. What a broad grant is, then, is a wide and unmeasured
// surface, where what holds is a check inside each service rather than anything
// in the profile. That is reason enough to replace All with an explicit list in
// any profile that is relied upon.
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

// Validate reports whether every name in the set can be written into a
// profile. It is for a caller holding a set it did not build, such as one
// compiling a configuration, that wants the error where the name was given
// rather than when a profile is rendered.
func (m MachSet) Validate() error {
	for _, name := range m.Names {
		if name == "" || hasInvalidSBPLChars(name, false) {
			return fmt.Errorf("%w: %q", ErrInvalidMachName, name)
		}
	}
	return nil
}

// normalize returns the set with its names sorted and deduplicated, and
// reports an error for any name that cannot be written into a profile. Names
// are dropped when All is set, since they add nothing.
func (m MachSet) normalize() (MachSet, error) {
	if m.All {
		return MachSet{All: true}, nil
	}
	if err := m.Validate(); err != nil {
		return MachSet{}, err
	}
	names := slices.Clone(m.Names)
	slices.Sort(names)
	return MachSet{Names: slices.Compact(names)}, nil
}

// merge returns a set permitting every lookup either set permits. Both sets
// must be normalized.
func (m MachSet) merge(n MachSet) MachSet {
	if m.All || n.All {
		return MachSet{All: true}
	}
	return MachSet{Names: mergeSorted(m.Names, n.Names)}
}

// intersect returns a set permitting only the lookups both sets permit. Both
// sets must be normalized.
func (m MachSet) intersect(n MachSet) MachSet {
	switch {
	case m.All && n.All:
		return MachSet{All: true}
	case m.All:
		return MachSet{Names: slices.Clone(n.Names)}
	case n.All:
		return MachSet{Names: slices.Clone(m.Names)}
	}
	return MachSet{Names: intersectSorted(m.Names, n.Names)}
}

// LocalhostHost is the only host an Endpoint can name today. See Endpoint.
const LocalhostHost = "localhost"

// Endpoint is a destination outbound connections may be made to.
//
// Only the loopback interface can be named: that is what confining a process
// to a local proxy needs, and it is the form measured to work. Widening this
// is not a matter of rendering a different string - it needs a decision about
// what a remote filter can express that the kernel will enforce, since the
// kernel matches connections rather than the names a configuration used. An
// endpoint naming anything else is refused by Validate rather than rendered
// into a rule that would not match.
type Endpoint struct {
	// Host must be LocalhostHost or a loopback address, which is normalized to
	// LocalhostHost when the endpoint is rendered.
	Host string
	// Port must be in 1-65535.
	Port int
}

// Loopback returns an endpoint per port on the loopback interface.
func Loopback(ports ...int) []Endpoint {
	out := make([]Endpoint, 0, len(ports))
	for _, port := range ports {
		out = append(out, Endpoint{Host: LocalhostHost, Port: port})
	}
	return out
}

// Validate reports whether the endpoint can be written into a profile. As with
// MachSet.Validate it is for a caller that wants the error where the endpoint
// was given.
func (e Endpoint) Validate() error {
	_, err := e.normalize()
	return err
}

// String renders the endpoint as host:port.
func (e Endpoint) String() string {
	return e.Host + ":" + strconv.Itoa(e.Port)
}

// normalize returns the endpoint with a loopback host spelled LocalhostHost,
// and reports an error for anything a profile cannot express.
func (e Endpoint) normalize() (Endpoint, error) {
	if e.Port < 1 || e.Port > 65535 {
		return Endpoint{}, fmt.Errorf("%w: %v", ErrInvalidPort, e.Port)
	}
	if strings.EqualFold(e.Host, LocalhostHost) {
		return Endpoint{Host: LocalhostHost, Port: e.Port}, nil
	}
	addr, err := netip.ParseAddr(e.Host)
	if err != nil || !addr.IsLoopback() {
		return Endpoint{}, fmt.Errorf("%w: %v: only the loopback interface can be named",
			ErrUnsupportedEndpoint, e)
	}
	return Endpoint{Host: LocalhostHost, Port: e.Port}, nil
}

func (e Endpoint) compare(f Endpoint) int {
	if c := cmp.Compare(e.Host, f.Host); c != 0 {
		return c
	}
	return cmp.Compare(e.Port, f.Port)
}

// Profile is a seatbelt policy. Everything not granted by a field is denied:
// the rendered profile denies by default, so the zero Profile permits nothing
// at all and is not a profile any process can run under.
//
// A Profile is deliberately not a general SBPL writer. It covers the
// operations needed to confine a command, in a form where two profiles can be
// combined with a defined result, which arbitrary SBPL cannot be: SBPL rules
// are last-match-wins, so appending one profile's rules to another's widens
// the first in ways that are not apparent from either. Policies that need
// something outside this model can be written as SBPL and given to Apply
// directly, at the cost of that guarantee.
//
// Profiles are combined with Composition, which is the only way they compose.
// A Profile written by hand needs no preparation: SBPL and Composition both
// resolve and validate what they are given.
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

// stdioDevices are the device nodes granted by Profile.Stdio.
var stdioDevices = []string{
	"/dev/null", "/dev/zero", "/dev/urandom", "/dev/tty",
	"/dev/stdout", "/dev/stderr", "/dev/dtracehelper",
}

// Loader returns the profile a dynamically linked macOS binary was measured to
// need in order to reach its own first instruction, and nothing else: no exec,
// no writes, no network, no Mach lookups, no stdio devices and no process
// capabilities beyond the one below. It is what belongs in a Composition's
// Base; what a command may then do is a Grant, and what no command may exceed
// is a Bound.
//
// It is one field, which is surprising enough to be worth saying why.
//
// SysctlRead is needed by any runtime that asks the kernel for the page size
// before it reaches main, which is both of the ones measured here. Go dies with
// "failed to get system page size"; Rust dies in its stack-guard setup with
// "failed to allocate a guard page: Invalid argument", then aborts. /bin/echo
// and /bin/sh start with it denied. It is granted here because its absence is
// invisible in a C program and fatal in a Go or Rust one.
//
// Nothing else is needed, and the measurements are worth stating because each
// one is a grant somebody would otherwise add:
//
// The loader needs no read rule for the system libraries. Everything under
// /usr/lib and /System/Library that a normal binary links comes from the dyld
// shared cache, which the kernel maps at exec time rather than the process
// reading it, and no file rule governs that. A binary linking a library from
// anywhere else - /opt/homebrew, a bundled framework - does need its path
// granted to Read, since that one is read from disk.
//
// The loader needs no read rule for the binary itself. process-exec on the path
// covers reading and mapping the main image.
//
// The loader needs no Mach lookups. This was the most surprising of them: a
// process confined by (deny default) with no mach-lookup rule at all execs
// /bin/echo, a Go binary, a cgo Go binary and /bin/sh, and gets git, make,
// python3 and openssl far enough to produce their own output. Mach services are
// needed by what a command does, not by how it starts, which matters because an
// unrestricted MachSet is the widest grant this package can emit; see MachSet.
//
// It needs no Fork, ProcessInfo, POSIXShmRead, Signal or Stdio either. Those
// are capabilities a command may want - anything that spawns a child needs Fork,
// anything that opens /dev/tty needs Stdio - and wanting them is for the
// command's own grant to say.
//
// The one filesystem rule the loader does need, a data read of the root
// directory, is not here because it is not a decision: Profile.SBPL emits it
// for any profile granting reads or exec. Without it a confined exec dies with
// SIGABRT before producing any output. See writeFilesystem.
//
// Measured on macOS 27.2.1 (Darwin 27.2.0, arm64), by applying a profile and
// exec'ing the binary, which is the shape every caller of this package uses.
func Loader() Profile {
	return Profile{SysctlRead: true}
}

// Composition builds the profile a command runs under. It is the only way
// profiles compose, and the order is fixed because it is the whole of the
// model rather than a parameter:
//
//	Base is what every command needs. Loader is what that is on macOS today.
//
//	Grants are what this command needs, added to Base. Adding widens, so the
//	result is only as narrow as the loosest grant, and a grant cannot be
//	trusted to confine anything by itself.
//
//	Bounds are what no command may exceed, applied last. Clamping cannot
//	widen, so a bound holds whatever the grants asked for - which is what makes
//	it the part of a policy that does not depend on a grant being right.
//
// Withheld paths accumulate throughout, in Base, Grants and Bounds alike:
// nothing in a composition can hand back a path that any of its inputs
// withheld.
//
// A bound given as a Grant would simply be another thing being added up, and a
// grant given as a Bound would narrow everything else to itself. Neither is
// expressible here, which is the reason this type exists rather than exported
// merge and intersect operations.
type Composition struct {
	// Base is the profile the others are applied to. The zero Profile grants
	// nothing, so an omitted Base means the grants stand alone.
	Base Profile
	// Grants are merged into Base in order.
	Grants []Profile
	// Bounds each clamp the result, in order.
	Bounds []Profile
}

// Profile returns the composed profile, resolved and validated. Each input is
// prepared exactly once, and an error names the input it came from.
func (c Composition) Profile() (Profile, error) {
	out, err := c.Base.normalize()
	if err != nil {
		return Profile{}, fmt.Errorf("base: %w", err)
	}
	for i, grant := range c.Grants {
		n, err := grant.normalize()
		if err != nil {
			return Profile{}, fmt.Errorf("grant[%v]: %w", i, err)
		}
		out = out.widen(n)
	}
	for i, bound := range c.Bounds {
		n, err := bound.normalize()
		if err != nil {
			return Profile{}, fmt.Errorf("bound[%v]: %w", i, err)
		}
		out = out.clamp(n)
	}
	return out, nil
}

// SBPL returns the composed profile rendered for Apply or Exec.
func (c Composition) SBPL() (string, error) {
	p, err := c.Profile()
	if err != nil {
		return "", err
	}
	return p.SBPL()
}

// normalize returns the profile with its paths resolved, its Mach names and
// endpoints validated, and everything in a deterministic order. SBPL and
// Composition both do this for what they are given, so a caller never needs
// to.
func (p Profile) normalize() (Profile, error) {
	var err error
	if p.Read, err = p.Read.normalize(); err != nil {
		return Profile{}, fmt.Errorf("read: %w", err)
	}
	if p.Write, err = p.Write.normalize(); err != nil {
		return Profile{}, fmt.Errorf("write: %w", err)
	}
	if p.Exec, err = p.Exec.normalize(); err != nil {
		return Profile{}, fmt.Errorf("exec: %w", err)
	}
	if p.MachLookup, err = p.MachLookup.normalize(); err != nil {
		return Profile{}, err
	}
	endpoints := make([]Endpoint, 0, len(p.Outbound))
	for _, e := range p.Outbound {
		n, err := e.normalize()
		if err != nil {
			return Profile{}, err
		}
		endpoints = append(endpoints, n)
	}
	p.Outbound = mergeSortedFunc(endpoints, nil, Endpoint.compare)
	return p, nil
}

// widen returns a profile granting everything either profile grants. Both must
// be normalized.
func (p Profile) widen(q Profile) Profile {
	return Profile{
		Read:         p.Read.widen(q.Read),
		Write:        p.Write.widen(q.Write),
		Exec:         p.Exec.widen(q.Exec),
		MachLookup:   p.MachLookup.merge(q.MachLookup),
		Outbound:     mergeSortedFunc(p.Outbound, q.Outbound, Endpoint.compare),
		Fork:         p.Fork || q.Fork,
		Signal:       p.Signal.widen(q.Signal),
		ProcessInfo:  p.ProcessInfo || q.ProcessInfo,
		SysctlRead:   p.SysctlRead || q.SysctlRead,
		POSIXShmRead: p.POSIXShmRead || q.POSIXShmRead,
		Stdio:        p.Stdio || q.Stdio,
	}
}

// clamp returns a profile granting only what both profiles grant, and
// withholding everything either withholds. Both must be normalized.
func (p Profile) clamp(q Profile) Profile {
	return Profile{
		Read:         p.Read.clamp(q.Read),
		Write:        p.Write.clamp(q.Write),
		Exec:         p.Exec.clamp(q.Exec),
		MachLookup:   p.MachLookup.intersect(q.MachLookup),
		Outbound:     intersectSortedFunc(p.Outbound, q.Outbound, Endpoint.compare),
		Fork:         p.Fork && q.Fork,
		Signal:       p.Signal.clamp(q.Signal),
		ProcessInfo:  p.ProcessInfo && q.ProcessInfo,
		SysctlRead:   p.SysctlRead && q.SysctlRead,
		POSIXShmRead: p.POSIXShmRead && q.POSIXShmRead,
		Stdio:        p.Stdio && q.Stdio,
	}
}

func mergeSortedFunc[T any](a, b []T, compare func(T, T) int) []T {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	merged := slices.Concat(a, b)
	slices.SortFunc(merged, compare)
	return slices.CompactFunc(merged, func(x, y T) bool { return compare(x, y) == 0 })
}

func intersectSortedFunc[T any](a, b []T, compare func(T, T) int) []T {
	common := make([]T, 0, min(len(a), len(b)))
	for i, j := 0, 0; i < len(a) && j < len(b); {
		switch c := compare(a[i], b[j]); {
		case c < 0:
			i++
		case c > 0:
			j++
		default:
			common = append(common, a[i])
			i++
			j++
		}
	}
	return common
}

func mergeSorted[T cmp.Ordered](a, b []T) []T {
	return mergeSortedFunc(a, b, cmp.Compare)
}

func intersectSorted[T cmp.Ordered](a, b []T) []T {
	return intersectSortedFunc(a, b, cmp.Compare)
}

// SBPL renders the profile as a sandbox profile language policy, ready to be
// given to Apply or Exec. The output is deterministic, so that two profiles
// granting the same thing render identically and a profile can be compared,
// logged or recorded as the record of what a command was allowed to do.
func (p Profile) SBPL() (string, error) {
	p, err := p.normalize()
	if err != nil {
		return "", err
	}
	out := &strings.Builder{}
	// Deny by default, so that anything not named below, the network and every
	// operation this type does not model included, is denied.
	out.WriteString("(version 1)\n(deny default)\n")
	p.writeOperations(out)
	p.writeFilesystem(out)
	p.writeNetwork(out)
	// Last, because SBPL is last-match-wins and an exclusion is only an
	// exclusion if nothing after it says otherwise.
	p.writeExclusions(out)
	return out.String(), nil
}

// writeOperations renders the operations that are granted wholesale rather
// than per path.
func (p Profile) writeOperations(out *strings.Builder) {
	for _, op := range []struct {
		granted bool
		rule    string
	}{
		{p.Fork, "(allow process-fork)"},
		{p.ProcessInfo, "(allow process-info*)"},
		// Signals are filtered by target, so this one is not of the form the
		// others are; see Signals.
		{p.Signal != NoSignals, p.Signal.rule()},
		{p.SysctlRead, "(allow sysctl-read)"},
		{p.POSIXShmRead, "(allow ipc-posix-shm-read*)"},
	} {
		if op.granted {
			fmt.Fprintf(out, "%v\n", op.rule)
		}
	}
	switch {
	case p.MachLookup.All:
		out.WriteString("(allow mach-lookup)\n")
	case len(p.MachLookup.Names) > 0:
		names := make([]string, 0, len(p.MachLookup.Names))
		for _, name := range p.MachLookup.Names {
			names = append(names, fmt.Sprintf("(global-name %q)", name))
		}
		fmt.Fprintf(out, "(allow mach-lookup %v)\n", strings.Join(names, " "))
	}
}

// writeFilesystem renders the path-filtered rules.
func (p Profile) writeFilesystem(out *strings.Builder) {
	// Resolving a path requires reading the metadata of every directory
	// leading to it, so a rule naming a file grants nothing on its own: the
	// open fails with EPERM and nothing says which of the two rules was
	// missing. path-ancestors grants exactly the directories on the way to
	// each path and nothing else in them.
	if ancestors := p.ancestorFilters(); ancestors != "" {
		fmt.Fprintf(out, "(allow file-read-metadata %v)\n", ancestors)
	}
	if len(p.Read.Allow) > 0 {
		// file-read* covers data, metadata and extended attributes;
		// file-map-executable is separate from it and is needed for every
		// library the process maps.
		fmt.Fprintf(out, "(allow file-read* file-map-executable %v)\n", p.Read.Allow.filters())
	}
	// Every absolute path is resolved from the root directory, and a subpath
	// rule for /x covers /x and below but not / itself. Without this a profile
	// whose reads are scoped by path - as against one that reads everything,
	// where the subpath is / and covers it - aborts a binary during exec with
	// SIGABRT, before it has produced any output, with nothing anywhere to say
	// what was refused. Metadata on / is not enough: reading the directory is a
	// data read.
	//
	// It is emitted for a profile granting exec and no reads at all, which is
	// the narrowest profile that can still run a command, because the abort
	// happens in the loader rather than in anything the command asked for. A
	// profile granting neither does not need it: nothing in it will exec, and
	// adding a read rule to a profile that grants no reads would be a grant the
	// caller did not make.
	if len(p.Read.Allow) > 0 || len(p.Exec.Allow) > 0 {
		out.WriteString("(allow file-read* (literal \"/\"))\n")
	}
	if len(p.Write.Allow) > 0 {
		fmt.Fprintf(out, "(allow file-write* %v)\n", p.Write.Allow.filters())
	}
	if len(p.Exec.Allow) > 0 {
		fmt.Fprintf(out, "(allow process-exec %v)\n", p.Exec.Allow.filters())
	}
	if p.Stdio {
		fmt.Fprintf(out, "(allow file-read* file-write-data file-ioctl %v)\n",
			Literal(stdioDevices...).filters())
	}
}

// ancestorFilters renders a path-ancestors filter for each path the profile
// grants, dropping any path another already leads through: a filter for
// /a/b/c covers /a and /a/b too, so only the deepest paths are needed.
//
// Both spellings of each path are included. The resolved one is needed because
// resolving a path reads the metadata of every directory on the way to it, so
// a rule naming a file grants nothing by itself. The unresolved one is needed
// because a process reaching that file through a symbolic link - /tmp and
// /var both are - has to traverse the link, which no rule about the file
// covers. Neither failure reports anything beyond EPERM on the open.
func (p Profile) ancestorFilters() string {
	capHint := len(p.Read.Allow) + len(p.Write.Allow) + len(p.Exec.Allow)
	if p.Stdio {
		capHint += len(stdioDevices)
	}
	paths := make([]string, 0, capHint)
	for _, set := range []PathSet{p.Read.Allow, p.Write.Allow, p.Exec.Allow} {
		for _, path := range set {
			paths = append(paths, path.Path)
			paths = append(paths, path.given...)
		}
	}
	if p.Stdio {
		paths = append(paths, stdioDevices...)
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)

	rendered := make([]string, 0, len(paths))
	for i, path := range paths {
		// The root has no ancestors, and a filter naming it is rejected as
		// malformed rather than ignored.
		if path == "/" {
			continue
		}
		covered := false
		for j, other := range paths {
			if i != j && strings.HasPrefix(other, strings.TrimSuffix(path, "/")+"/") {
				covered = true
				break
			}
		}
		if !covered {
			rendered = append(rendered, fmt.Sprintf("(path-ancestors %q)", path))
		}
	}
	return strings.Join(rendered, " ")
}

// writeExclusions renders the rules that withhold paths from what the grants
// above cover. The operations mirror those granted, so that a path withheld
// from Read is withheld from mapping as executable too; without that a library
// could still be loaded from a path excluded from reading.
func (p Profile) writeExclusions(out *strings.Builder) {
	for _, rule := range []struct {
		paths PathSet
		ops   string
	}{
		{p.Read.Deny, "file-read* file-map-executable"},
		{p.Write.Deny, "file-write*"},
		{p.Exec.Deny, "process-exec"},
	} {
		if len(rule.paths) > 0 {
			fmt.Fprintf(out, "(deny %v %v)\n", rule.ops, rule.paths.denyFilters())
		}
	}
}

// writeNetwork renders the outbound network rules. It runs after (deny default)
// and before writeExclusions, which only emits filesystem denials.
func (p Profile) writeNetwork(out *strings.Builder) {
	for _, e := range p.Outbound {
		fmt.Fprintf(out, "(allow network-outbound (remote tcp %q))\n", e.String())
	}
}

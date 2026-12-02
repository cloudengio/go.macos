// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package seatbelt

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// MachSet is the set of Mach services a profile permits lookups of. Mach is
// the way a confined process reaches the rest of the system, and a service
// does work on its caller's behalf that the caller's own rules say nothing
// about, so this is the field to be most careful with.
//
// It is not, by itself, a way out of a (deny default) profile. The route
// usually cited - reach LaunchServices, have a URL opened in a browser, and so
// send data out without touching a socket - needs the lsopen operation as
// well, which such a profile does not grant and this package never emits.
// Measured under Baseline, which permits every lookup, a check of lsopen comes
// back denied while one of mach-lookup comes back allowed; and Apple's own
// profiles grant (allow lsopen) separately from their mach-lookup lists, which
// is what one would expect of an operation that is not implied by reaching the
// service. What a broad grant is, then, is a wide and unmeasured surface,
// where what holds is a check inside each service rather than anything in the
// profile. That is reason enough to replace All with an explicit list in any
// profile that is relied upon.
type MachSet struct {
	// All permits every lookup. It is what is needed to exec a dynamically
	// linked binary today, see Baseline, and it should be replaced by an
	// explicit list in any profile that is relied upon.
	All bool
	// Names are the global names that may be looked up, e.g.
	// com.apple.system.notification_center.
	Names []string
}

// Normalize returns the set with its names sorted and deduplicated, and
// reports an error for any name that cannot be written into a profile. Names
// are dropped when All is set, since they add nothing.
func (m MachSet) Normalize() (MachSet, error) {
	if m.All {
		return MachSet{All: true}, nil
	}
	for _, name := range m.Names {
		if name == "" || hasInvalidSBPLChars(name, false) {
			return MachSet{}, fmt.Errorf("%w: %q", ErrInvalidMachName, name)
		}
	}
	names := slices.Clone(m.Names)
	slices.Sort(names)
	return MachSet{Names: slices.Compact(names)}, nil
}

// Merge returns a set permitting every lookup either set permits. Both sets
// must be normalized.
func (m MachSet) Merge(n MachSet) MachSet {
	if m.All || n.All {
		return MachSet{All: true}
	}
	return MachSet{Names: mergeSorted(m.Names, n.Names)}
}

// Intersect returns a set permitting only the lookups both sets permit. Both
// sets must be normalized.
func (m MachSet) Intersect(n MachSet) MachSet {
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

// Exclusions are paths withheld from what a profile otherwise grants. They
// exist because the useful grant is almost always "this tree except a few
// things in it": a home directory without its credentials, a repository
// without its .git/hooks. Enumerating the rest of a tree instead is both
// unreadable and wrong the moment a directory is added to it.
//
// An exclusion is not a grant of any kind and cannot widen a profile. It
// narrows one, and only in the dimension it names: excluding a path from Read
// says nothing about writing it.
//
// SBPL rules are last-match-wins, which is what makes this expressible at all:
// Profile.SBPL emits every exclusion after every grant, so the exclusion
// decides. It is also why these are a separate type rather than a negative
// entry in a PathSet - the rules have to be ordered, and a set has no order.
type Exclusions struct {
	// Read, Write and Exec are withheld from the correspondingly named
	// fields of a Profile.
	Read  PathSet
	Write PathSet
	Exec  PathSet
}

// Normalize returns the exclusions with every path set normalized.
func (e Exclusions) Normalize() (Exclusions, error) {
	var err error
	if e.Read, err = e.Read.Normalize(); err != nil {
		return Exclusions{}, fmt.Errorf("read: %w", err)
	}
	if e.Write, err = e.Write.Normalize(); err != nil {
		return Exclusions{}, fmt.Errorf("write: %w", err)
	}
	if e.Exec, err = e.Exec.Normalize(); err != nil {
		return Exclusions{}, fmt.Errorf("exec: %w", err)
	}
	return e, nil
}

// Union returns the exclusions withholding everything either withholds. Both
// must be normalized.
//
// It is the only way exclusions compose, in both Profile.Merge and
// Profile.Intersect. An exclusion is a restriction rather than a grant, and
// the alternative - keeping only what both inputs withheld, so that merging
// could cancel one - loses a restriction silently in the commonest
// composition there is: Baseline withholds nothing, so merging it with a
// policy that withholds a credential directory would grant that directory
// back. Restrictions therefore accumulate and nothing removes them.
func (e Exclusions) Union(f Exclusions) Exclusions {
	return Exclusions{
		Read:  e.Read.Merge(f.Read),
		Write: e.Write.Merge(f.Write),
		Exec:  e.Exec.Merge(f.Exec),
	}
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

	// Deny withholds paths from Read, Write and Exec. It can only narrow what
	// they grant, never widen it, and a path it names need not be one they
	// cover: an exclusion of something already denied is harmless.
	Deny Exclusions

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

// stdioDevices are the device nodes granted by Profile.Stdio.
var stdioDevices = []string{
	"/dev/null", "/dev/zero", "/dev/urandom", "/dev/tty",
	"/dev/stdout", "/dev/stderr", "/dev/dtracehelper",
}

// Baseline returns a profile granting what a dynamically linked macOS binary
// was measured to need in order to start at all, and nothing else: no writes,
// no exec and no network.
//
// Its reads and Mach lookups are unrestricted, which is too broad for a
// profile that is relied upon. It is a starting point for one, not an example
// of one: merge in what a command needs, then clamp the result to an outer
// bound with Intersect, and narrow the reads to the directories the command
// actually loads from. Mach lookups deserve the same treatment and are the
// more important of the two, since a reachable service will act on the
// process's behalf; see MachSet.
//
// Reads can be scoped by path - Profile.SBPL handles the rules that makes
// necessary - at the cost of having to know what the command loads.
//
// A process that applies a profile to itself and does not exec needs much less
// than this, and can be confined much more tightly.
func Baseline() Profile {
	return Profile{
		Read:         Everything(),
		MachLookup:   MachSet{All: true},
		Fork:         true,
		Signal:       true,
		ProcessInfo:  true,
		SysctlRead:   true,
		POSIXShmRead: true,
		Stdio:        true,
	}
}

// Normalize returns the profile with its path sets and Mach names normalized,
// its ports sorted and deduplicated, and every value validated. SBPL does this
// for itself, so it is only needed before Merge or Intersect, which rely on
// their inputs being normalized.
func (p Profile) Normalize() (Profile, error) {
	var err error
	if p.Read, err = p.Read.Normalize(); err != nil {
		return Profile{}, fmt.Errorf("read: %w", err)
	}
	if p.Write, err = p.Write.Normalize(); err != nil {
		return Profile{}, fmt.Errorf("write: %w", err)
	}
	if p.Exec, err = p.Exec.Normalize(); err != nil {
		return Profile{}, fmt.Errorf("exec: %w", err)
	}
	if p.Deny, err = p.Deny.Normalize(); err != nil {
		return Profile{}, fmt.Errorf("deny: %w", err)
	}
	if p.MachLookup, err = p.MachLookup.Normalize(); err != nil {
		return Profile{}, err
	}
	for _, port := range p.LoopbackTCP {
		if port < 1 || port > 65535 {
			return Profile{}, fmt.Errorf("%w: %v", ErrInvalidPort, port)
		}
	}
	ports := slices.Clone(p.LoopbackTCP)
	slices.Sort(ports)
	p.LoopbackTCP = slices.Compact(ports)
	return p, nil
}

// Merge returns a profile granting everything either profile grants. It is how
// a profile is assembled: a baseline merged with what one command needs. Note
// the direction - this widens, and the result is only as safe as the loosest
// of its inputs, so an outer bound belongs in an Intersect afterwards rather
// than in one of the inputs here.
//
// Exclusions do not widen with the grants. They accumulate: the result
// withholds everything either input withholds, so merging cannot cancel a
// restriction. See Exclusions.Union for why that is the only safe direction.
func (p Profile) Merge(q Profile) (Profile, error) {
	p, err := p.Normalize()
	if err != nil {
		return Profile{}, err
	}
	if q, err = q.Normalize(); err != nil {
		return Profile{}, err
	}
	return Profile{
		Read:         p.Read.Merge(q.Read),
		Write:        p.Write.Merge(q.Write),
		Exec:         p.Exec.Merge(q.Exec),
		Deny:         p.Deny.Union(q.Deny),
		MachLookup:   p.MachLookup.Merge(q.MachLookup),
		LoopbackTCP:  mergeSorted(p.LoopbackTCP, q.LoopbackTCP),
		Fork:         p.Fork || q.Fork,
		Signal:       p.Signal || q.Signal,
		ProcessInfo:  p.ProcessInfo || q.ProcessInfo,
		SysctlRead:   p.SysctlRead || q.SysctlRead,
		POSIXShmRead: p.POSIXShmRead || q.POSIXShmRead,
		Stdio:        p.Stdio || q.Stdio,
	}, nil
}

// Intersect returns a profile granting only what both profiles grant. It
// cannot widen either input, which is what makes it usable as an outer bound:
// whatever a per-command policy asks for, the result grants nothing the bound
// does not.
//
// It is not a substitute for the kernel composing two profiles, which it will
// not do - a profile can only be applied once per process. The intersection is
// computed here so that a single profile, already narrowed, is what the
// process applies.
//
// Exclusions accumulate here as they do in Merge, so a bound can withhold a
// path whatever the profile it is clamping had to say about it.
func (p Profile) Intersect(q Profile) (Profile, error) {
	p, err := p.Normalize()
	if err != nil {
		return Profile{}, err
	}
	if q, err = q.Normalize(); err != nil {
		return Profile{}, err
	}
	return Profile{
		Read:         p.Read.Intersect(q.Read),
		Write:        p.Write.Intersect(q.Write),
		Exec:         p.Exec.Intersect(q.Exec),
		Deny:         p.Deny.Union(q.Deny),
		MachLookup:   p.MachLookup.Intersect(q.MachLookup),
		LoopbackTCP:  intersectSorted(p.LoopbackTCP, q.LoopbackTCP),
		Fork:         p.Fork && q.Fork,
		Signal:       p.Signal && q.Signal,
		ProcessInfo:  p.ProcessInfo && q.ProcessInfo,
		SysctlRead:   p.SysctlRead && q.SysctlRead,
		POSIXShmRead: p.POSIXShmRead && q.POSIXShmRead,
		Stdio:        p.Stdio && q.Stdio,
	}, nil
}

func mergeSorted[T cmp.Ordered](a, b []T) []T {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	merged := slices.Concat(a, b)
	slices.Sort(merged)
	return slices.Compact(merged)
}

func intersectSorted[T cmp.Ordered](a, b []T) []T {
	common := make([]T, 0, min(len(a), len(b)))
	for i, j := 0, 0; i < len(a) && j < len(b); {
		switch {
		case a[i] < b[j]:
			i++
		case b[j] < a[i]:
			j++
		default:
			common = append(common, a[i])
			i++
			j++
		}
	}
	return common
}

// SBPL renders the profile as a sandbox profile language policy, ready to be
// given to Apply or Exec. The output is deterministic, so that two profiles
// granting the same thing render identically and a profile can be compared,
// logged or recorded as the record of what a command was allowed to do.
func (p Profile) SBPL() (string, error) {
	p, err := p.Normalize()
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
		{p.Fork, "process-fork"},
		{p.ProcessInfo, "process-info*"},
		{p.Signal, "signal"},
		{p.SysctlRead, "sysctl-read"},
		{p.POSIXShmRead, "ipc-posix-shm-read*"},
	} {
		if op.granted {
			fmt.Fprintf(out, "(allow %v)\n", op.rule)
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
	if len(p.Read) > 0 {
		// file-read* covers data, metadata and extended attributes;
		// file-map-executable is separate from it and is needed for every
		// library the process maps.
		fmt.Fprintf(out, "(allow file-read* file-map-executable %v)\n", p.Read.filters())
		// Every absolute path is resolved from the root directory, and a
		// subpath rule for /x covers /x and below but not / itself. Without
		// this a profile whose reads are scoped by path - as against one that
		// reads everything, where the subpath is / and covers it - aborts a
		// binary during exec, before it has produced any output, with nothing
		// anywhere to say what was refused. Metadata on / is not enough:
		// reading the directory is a data read.
		out.WriteString("(allow file-read* (literal \"/\"))\n")
	}
	if len(p.Write) > 0 {
		fmt.Fprintf(out, "(allow file-write* %v)\n", p.Write.filters())
	}
	if len(p.Exec) > 0 {
		fmt.Fprintf(out, "(allow process-exec %v)\n", p.Exec.filters())
	}
	if p.Stdio {
		fmt.Fprintf(out, "(allow file-read* file-write-data file-ioctl %v)\n",
			Literal(stdioDevices...).filters())
	}
}

// ancestorFilters renders a path-ancestors filter for each path the profile
// names, dropping any path another already leads through: a filter for
// /a/b/c covers /a and /a/b too, so only the deepest paths are needed.
//
// Both spellings of each path are included. The resolved one is needed because
// resolving a path reads the metadata of every directory on the way to it, so
// a rule naming a file grants nothing by itself. The unresolved one is needed
// because a process reaching that file through a symbolic link - /tmp and
// /var both are - has to traverse the link, which no rule about the file
// covers. Neither failure reports anything beyond EPERM on the open.
func (p Profile) ancestorFilters() string {
	capHint := len(p.Read) + len(p.Write) + len(p.Exec)
	if p.Stdio {
		capHint += len(stdioDevices)
	}
	paths := make([]string, 0, capHint)
	for _, set := range []PathSet{p.Read, p.Write, p.Exec} {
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
// above cover. The operations mirror those granted, so that an exclusion from
// Read withholds mapping the file as executable too; without that a library
// could still be loaded from a path excluded from reading.
func (p Profile) writeExclusions(out *strings.Builder) {
	for _, rule := range []struct {
		paths PathSet
		ops   string
	}{
		{p.Deny.Read, "file-read* file-map-executable"},
		{p.Deny.Write, "file-write*"},
		{p.Deny.Exec, "process-exec"},
	} {
		if len(rule.paths) > 0 {
			fmt.Fprintf(out, "(deny %v %v)\n", rule.ops, rule.paths.denyFilters())
		}
	}
}

// writeNetwork renders the network rules. The loopback grants come last
// because SBPL rules are last-match-wins and they have to follow, rather than
// precede, anything that denies the network.
func (p Profile) writeNetwork(out *strings.Builder) {
	for _, port := range p.LoopbackTCP {
		fmt.Fprintf(out, "(allow network-outbound (remote tcp \"localhost:%v\"))\n", port)
	}
}

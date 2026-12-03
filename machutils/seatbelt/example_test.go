// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package seatbelt_test

import (
	"fmt"
	"log"
	"os"
	"os/exec"

	"cloudeng.io/macos/machutils/seatbelt"
)

// Example composes a policy for one invocation of one command: it may read the
// project it was pointed at, write only the output directory inside it, run
// only the binary it was asked to run, and reach only the proxy whose port is
// not known until launch time.
//
// The three parts of a Composition are not interchangeable, and that is the
// whole of the model. The base is what every command needs. A grant is what
// this command needs, added on top, so the result is only as narrow as the
// loosest grant. A bound is applied last and cannot widen anything, so it
// holds whatever the grants asked for. A bound passed as a grant would be one
// more thing being added up rather than a limit on the total.
func Example() {
	// What this invocation is allowed to do, as the caller asking for it sees
	// it. Nothing here is trusted to be reasonable.
	// It asks to read the whole filesystem, which is the usual shape of a grant
	// written by whoever wants the command to work rather than by whoever has
	// to live with it.
	grants := seatbelt.Profile{
		Read:     seatbelt.Access{Allow: seatbelt.Subtree("/")},
		Write:    seatbelt.Access{Allow: seatbelt.Subtree("/private/tmp/project/out")},
		Exec:     seatbelt.Access{Allow: seatbelt.Literal("/usr/bin/true")},
		Outbound: seatbelt.Loopback(8080),
		Fork:     true,
		Stdio:    true,
	}

	// The outer bound: the most any invocation may be granted, whatever it
	// asked for. This is where the grant above stops being the last word.
	bound := seatbelt.Loader()
	bound.Read = seatbelt.Access{Allow: seatbelt.Subtree("/usr/lib", "/private/tmp/project")}
	bound.Write = seatbelt.Access{Allow: seatbelt.Subtree("/private/tmp/project")}
	bound.Exec = seatbelt.Access{Allow: seatbelt.Subtree("/usr/bin")}
	bound.Outbound = seatbelt.Loopback(8080)
	bound.Fork = true
	bound.Stdio = true

	// Loader is what a dynamically linked binary needs in order to reach its
	// own first instruction: one sysctl read, and no reads, writes, exec,
	// network or Mach lookups at all.
	sbpl, err := seatbelt.Composition{
		Base:   seatbelt.Loader(),
		Grants: []seatbelt.Profile{grants},
		Bounds: []seatbelt.Profile{bound},
	}.SBPL()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Print(sbpl)

	// Output:
	// (version 1)
	// (deny default)
	// (allow process-fork)
	// (allow sysctl-read)
	// (allow file-read-metadata (path-ancestors "/dev/dtracehelper") (path-ancestors "/dev/null") (path-ancestors "/dev/stderr") (path-ancestors "/dev/stdout") (path-ancestors "/dev/tty") (path-ancestors "/dev/urandom") (path-ancestors "/dev/zero") (path-ancestors "/private/tmp/project/out") (path-ancestors "/usr/bin/true") (path-ancestors "/usr/lib"))
	// (allow file-read* file-map-executable (subpath "/private/tmp/project") (subpath "/usr/lib"))
	// (allow file-read* (literal "/"))
	// (allow file-write* (subpath "/private/tmp/project/out"))
	// (allow process-exec (literal "/usr/bin/true"))
	// (allow file-read* file-write-data file-ioctl (literal "/dev/null") (literal "/dev/zero") (literal "/dev/urandom") (literal "/dev/tty") (literal "/dev/stdout") (literal "/dev/stderr") (literal "/dev/dtracehelper"))
	// (allow network-outbound (remote tcp "localhost:8080"))
}

// ExampleComposition shows grants adding up, which is what assembling a
// profile out of a base and a command's needs amounts to. The direction
// matters: the result is only as narrow as the loosest grant, so a limit does
// not belong in one.
func ExampleComposition() {
	profile, err := seatbelt.Composition{
		Grants: []seatbelt.Profile{
			{
				Exec:     seatbelt.Access{Allow: seatbelt.Literal("/bin/sh")},
				Outbound: seatbelt.Loopback(8080),
			},
			// /bin/sh re-execs itself as /bin/bash, so a profile naming only
			// the command asked for aborts it during exec with nothing to say
			// why.
			{
				Exec:     seatbelt.Access{Allow: seatbelt.Literal("/bin/bash")},
				Outbound: seatbelt.Loopback(9090),
			},
		},
	}.Profile()
	if err != nil {
		log.Fatal(err)
	}
	for _, p := range profile.Exec.Allow {
		fmt.Println("exec", p.Path)
	}
	fmt.Println("outbound", profile.Outbound)

	// Output:
	// exec /bin/bash
	// exec /bin/sh
	// outbound [localhost:8080 localhost:9090]
}

// ExampleComposition_bound shows an outer bound applied to a grant that asked
// for more than it. A bound is the only part of a composition that can be
// trusted not to grant something no input did, which is what makes it the part
// to put between a caller's request and what is applied.
//
// Note that the kernel will not do this: a profile can be applied only once
// per process and cannot be narrowed afterwards, so the bound is applied here
// and a single, already narrow profile is what the process applies.
func ExampleComposition_bound() {
	requested := seatbelt.Profile{
		Read:     seatbelt.Everything(),
		Write:    seatbelt.Access{Allow: seatbelt.Subtree("/private/tmp")},
		Outbound: seatbelt.Loopback(8080, 9090),
		Fork:     true,
	}
	bound := seatbelt.Profile{
		Read:     seatbelt.Access{Allow: seatbelt.Subtree("/usr/lib")},
		Write:    seatbelt.Access{Allow: seatbelt.Subtree("/private/tmp/project/out")},
		Outbound: seatbelt.Loopback(8080),
	}

	allowed, err := seatbelt.Composition{
		Grants: []seatbelt.Profile{requested},
		Bounds: []seatbelt.Profile{bound},
	}.Profile()
	if err != nil {
		log.Fatal(err)
	}
	for _, p := range allowed.Read.Allow {
		fmt.Println("read", p.Path)
	}
	// The narrower of the two survives: a write to the whole of /private/tmp
	// was asked for and only the one directory inside it is granted.
	for _, p := range allowed.Write.Allow {
		fmt.Println("write", p.Path)
	}
	fmt.Println("outbound", allowed.Outbound)
	// The bound did not grant it, so neither does the result.
	fmt.Println("fork", allowed.Fork)

	// Output:
	// read /usr/lib
	// write /private/tmp/project/out
	// outbound [localhost:8080]
	// fork false
}

// ExampleAccess shows what withholding is for, and that it is not symmetrical
// with granting: a composition adds up what is withheld as well as what is
// granted, so nothing that is withheld anywhere can be handed back by
// something composed with it.
func ExampleAccess() {
	home := seatbelt.Access{
		Allow: seatbelt.Subtree("/private/tmp/project"),
		// The useful grant is almost always a tree without a few things in it.
		Deny: seatbelt.Literal("/private/tmp/project/.env"),
	}

	profile, err := seatbelt.Composition{
		// A base that reads everything and withholds nothing.
		Base:   seatbelt.Profile{Read: seatbelt.Everything()},
		Grants: []seatbelt.Profile{{Read: home}},
	}.Profile()
	if err != nil {
		log.Fatal(err)
	}
	for _, p := range profile.Read.Allow {
		fmt.Println("read", p.Path)
	}
	for _, p := range profile.Read.Deny {
		fmt.Println("but not", p.Path)
	}

	// Output:
	// read /
	// but not /private/tmp/project/.env
}

// ExampleSubtree shows why a path set resolves what it is given, and why it
// keeps what it was given as well.
//
// Seatbelt matches resolved paths, and on macOS /tmp is a link into /private,
// so a rule naming /tmp/x matches nothing - not even an access through /tmp/x.
// That is the easiest way to write a profile that appears to grant something
// and does not: the profile compiles, and every access it was meant to permit
// fails with EPERM. Profile.SBPL also emits the grants needed to traverse the
// link, which no rule about the file itself covers.
//
// A profile needs none of this done for it; Normalize is for a caller holding
// a set of its own, which wants a bad path reported where it was written.
func ExampleSubtree() {
	set, err := seatbelt.Subtree("/tmp/project").Normalize()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(set[0].Path)

	// Output:
	// /private/tmp/project
}

// ExampleApply shows a process confining itself. It has no output because it
// cannot be run as a test: a profile cannot be removed, widened or replaced, so
// applying one here would confine the rest of the test binary's run - every
// later test included - and nothing could undo it. That is also why this
// package's own tests exercise each case in a subprocess of its own.
//
// A profile a running process applies to itself can be far tighter than one it
// can exec under, since nothing has to satisfy a dynamic loader afterwards.
func ExampleApply() {
	profile := seatbelt.Profile{
		// Nothing may be written, nothing executed and nothing reached over
		// the network: everything a Profile does not grant is denied.
		Read:       seatbelt.Access{Allow: seatbelt.Subtree("/usr/lib", "/private/etc")},
		MachLookup: seatbelt.MachSet{Names: []string{"com.apple.system.notification_center"}},
		SysctlRead: true,
		Stdio:      true,
	}
	sbpl, err := profile.SBPL()
	if err != nil {
		log.Fatal(err)
	}
	if err := seatbelt.Apply(sbpl); err != nil {
		log.Fatal(err)
	}
	// From here on this process, and anything it goes on to exec, can do no
	// more than the profile allows. A second Apply fails with EPERM whether it
	// would widen the policy or narrow it.
}

// ExampleExec shows the one way a policy is attached to a command invocation:
// the process that is about to become the command applies the profile, and
// then becomes it. It has no output for the same reason as ExampleApply, and
// one more - Exec returns only on failure.
//
// This is what a helper binary does, not what a long-lived process does. A
// caller that wants to run several commands under different policies needs a
// fresh process for each, since the first profile applied is the only one that
// process will ever have. See cmd/cloudeng-seatbelt-helper and Example_broker.
func ExampleExec() {
	sbpl, err := seatbelt.Composition{
		Base: seatbelt.Loader(),
		Grants: []seatbelt.Profile{{
			Exec:  seatbelt.Access{Allow: seatbelt.Literal("/bin/sh", "/bin/bash")},
			Write: seatbelt.Access{Allow: seatbelt.Subtree("/private/tmp/project/out")},
			Fork:  true,
			Stdio: true,
		}},
	}.SBPL()
	if err != nil {
		log.Fatal(err)
	}
	argv := []string{"/bin/sh", "-c", ": > /private/tmp/project/out/w"}
	// Exec does not return on success: this process is the command now.
	log.Fatal(seatbelt.Exec(sbpl, argv, os.Environ()))
}

// Example_broker shows the caller's side of the same thing, which is where the
// policy decisions belong. It has no output because it depends on a built
// helper binary and on the directories a real policy would name.
//
// It is written out longhand to show what the mechanism is, not because a
// caller should write it. cloudeng.io/macos/machutils/seatbelt/sbexec does all
// of this for an [os/exec.Cmd], without a second binary - it re-execs the
// calling program - and does the parts this leaves out, such as writing the
// profile without deadlocking on one larger than the pipe buffer, and not
// disturbing descriptors the caller passed in ExtraFiles itself.
//
// The process doing this must not itself be confined. It is not a privilege it
// holds so much as the absence of one it cannot regain: it has to be able to
// spawn a process that applies a profile, and a confined process cannot, since
// the profile it is already under is the only one its children will ever get.
//
// The profile travels on a descriptor rather than as a path or an argument, so
// that there is no file to be swapped between being written and being read, and
// no copy of the policy in the confined process's own arguments.
func Example_broker() {
	sbpl, err := seatbelt.Composition{
		Base: seatbelt.Loader(),
		Grants: []seatbelt.Profile{{
			Exec:  seatbelt.Access{Allow: seatbelt.Literal("/bin/sh", "/bin/bash")},
			Write: seatbelt.Access{Allow: seatbelt.Subtree("/private/tmp/project/out")},
			Fork:  true,
			Stdio: true,
		}},
	}.SBPL()
	if err != nil {
		log.Fatal(err)
	}

	read, write, err := os.Pipe()
	if err != nil {
		log.Fatal(err)
	}

	// The helper's -profile-fd defaults to 3, the first descriptor after the
	// standard three, which is what ExtraFiles assigns here. A caller passing
	// descriptors of its own names the number instead.
	cmd := exec.Command("cloudeng-seatbelt-helper", //nolint:gosec // the command is a literal
		"/bin/sh", "-c", ": > /private/tmp/project/out/w")
	cmd.ExtraFiles = []*os.File{read}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		log.Fatal(err)
	}
	// The child has its own copy of the read end now, and this one would
	// otherwise keep the pipe open against itself.
	if err := read.Close(); err != nil {
		log.Fatal(err)
	}
	if _, err := write.WriteString(sbpl); err != nil {
		log.Fatal(err)
	}
	// The helper reads to end of file, so the policy is not complete until the
	// write end is closed.
	if err := write.Close(); err != nil {
		log.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		log.Fatal(err)
	}
	// The profile is also the record of what that invocation was allowed to
	// do: SBPL renders deterministically, so it can be logged and compared.
}

// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package sbexec_test

import (
	"fmt"
	"log"
	"os"
	"os/exec"

	"cloudeng.io/macos/machutils/seatbelt"
	"cloudeng.io/macos/machutils/seatbelt/sbexec"
)

// ExampleRun is the whole of the package: render a profile, build an exec.Cmd as
// usual, run it. It is not run here because the profile names directories that
// only a real one would.
func ExampleRun() {
	p := seatbelt.Profile{SysctlRead: true}
	p.Exec = seatbelt.Access{Allow: seatbelt.Subtree("/usr/bin")}
	p.Write = seatbelt.Access{Allow: seatbelt.Subtree("/private/tmp/project/out")}
	profile, err := p.SBPL()
	if err != nil {
		log.Fatal(err)
	}

	cmd := exec.Command("/usr/bin/git", "status", "--porcelain")
	cmd.Dir = "/private/tmp/project"
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := sbexec.Run(profile, cmd); err != nil {
		log.Fatal(err)
	}
}

// ExampleConfine shows why Confine is exported rather than left inside Run:
// what happens to the Cmd afterwards is the caller's business, and all of
// os/exec still works on it.
func ExampleConfine() {
	profile, err := seatbelt.Profile{SysctlRead: true}.SBPL()
	if err != nil {
		log.Fatal(err)
	}

	cmd := exec.Command("/usr/bin/git", "rev-parse", "HEAD")
	cmd.Dir = "/private/tmp/project"
	if err := sbexec.Confine(profile, cmd); err != nil {
		log.Fatal(err)
	}
	// Run and Start and Wait, Output and CombinedOutput, StdinPipe and
	// StdoutPipe, the context from CommandContext, Cancel and WaitDelay: it is
	// still a Cmd.
	out, err := cmd.Output()
	// The one thing Run and Start would have done is close the parent's copy
	// of the profile descriptor, which is the last thing Confine appended.
	cmd.ExtraFiles[len(cmd.ExtraFiles)-1].Close()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(out))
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
	if err := sbexec.Apply(sbpl); err != nil {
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
		Base: seatbelt.Profile{SysctlRead: true},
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
	log.Fatal(sbexec.Exec(sbpl, argv, os.Environ()))
}

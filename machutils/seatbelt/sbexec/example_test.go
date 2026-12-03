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
	p := seatbelt.Baseline()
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
	profile, err := seatbelt.Baseline().SBPL()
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

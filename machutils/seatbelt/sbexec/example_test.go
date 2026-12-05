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

	"cloudeng.io/macos/machutils/seatbelt/sbexec"
	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

// ExampleRun is the whole of the package: compose a profile, build an exec.Cmd
// as usual, run it. It is not run here because the profile names directories
// that only a real one would.
//
// A profile a command is exec'd under starts with [sbpl.Loader] for that
// command, because the image replacing the process has to be able to reach its
// own first instruction. Everything after it is what this invocation is
// allowed to do.
func ExampleRun() {
	loader, err := sbpl.Loader("/usr/bin/git")
	if err != nil {
		log.Fatal(err)
	}
	write, err := sbpl.AllowWrite(sbpl.Subtree("/private/tmp/project/out")...)
	if err != nil {
		log.Fatal(err)
	}
	profile, err := sbpl.Compose(loader, write)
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
	loader, err := sbpl.Loader("/usr/bin/git")
	if err != nil {
		log.Fatal(err)
	}
	profile, err := sbpl.Compose(loader)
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
// That is why [sbpl.Compose] is given an empty loader fragment here.
func ExampleApply() {
	// Nothing may be written, nothing executed and nothing reached over the
	// network: everything these fragments do not grant is denied.
	read, err := sbpl.AllowRead(sbpl.Subtree("/usr/lib", "/private/etc")...)
	if err != nil {
		log.Fatal(err)
	}
	mach, err := sbpl.MachLookup("com.apple.system.notification_center")
	if err != nil {
		log.Fatal(err)
	}
	runtime, err := sbpl.ProcessRuntime()
	if err != nil {
		log.Fatal(err)
	}
	stdio, err := sbpl.Stdio()
	if err != nil {
		log.Fatal(err)
	}
	profile, err := sbpl.Compose("", read, mach, runtime, stdio)
	if err != nil {
		log.Fatal(err)
	}
	if err := sbexec.Apply(profile); err != nil {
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
// process will ever have. See cmd/cloudeng-seatbelt-helper.
func ExampleExec() {
	loader, err := sbpl.Loader("/bin/sh")
	if err != nil {
		log.Fatal(err)
	}
	// /bin/sh re-execs itself as /bin/bash, so a profile naming only the
	// command asked for aborts it during exec with nothing to say why.
	invocations, err := sbpl.Invocations(true, "/bin/sh", "/bin/bash")
	if err != nil {
		log.Fatal(err)
	}
	write, err := sbpl.AllowWrite(sbpl.Subtree("/private/tmp/project/out")...)
	if err != nil {
		log.Fatal(err)
	}
	stdio, err := sbpl.Stdio()
	if err != nil {
		log.Fatal(err)
	}
	profile, err := sbpl.Compose(loader, invocations, write, stdio)
	if err != nil {
		log.Fatal(err)
	}
	argv := []string{"/bin/sh", "-c", ": > /private/tmp/project/out/w"}
	// Exec does not return on success: this process is the command now.
	log.Fatal(sbexec.Exec(profile, argv, os.Environ()))
}

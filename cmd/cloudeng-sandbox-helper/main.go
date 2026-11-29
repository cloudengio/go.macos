// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Command cloudeng-sandbox-helper runs one command under one seatbelt
// profile. It reads the profile from file descriptor 3, applies it to itself,
// and then becomes the command.
//
// Usage:
//
//	cloudeng-sandbox-helper /absolute/path/to/command [arguments...]   3</profile.sb
//
// It exists because a seatbelt profile can only be applied once per process
// and cannot be changed afterwards, so a policy per command invocation means a
// process per command invocation, and because Go cannot apply one between fork
// and exec. A caller that wants to run a command under a composed policy
// spawns this with the profile on a pipe, and what it spawns is the command,
// already confined.
//
// It is deliberately tiny and takes no decisions. It applies whatever profile
// it is given to whatever command it is given, so it confers nothing on its
// caller: it can only remove access, never add any, and a process that runs it
// ends up with less than it started with. The policy decisions belong in
// whatever spawns it, which must not itself be confined, since it has to be
// able to spawn a process that applies a different profile each time.
//
// The profile arrives on a descriptor rather than as a path or an argument so
// that there is no file for anything to swap between being written and being
// read, and no copy of the policy in the process arguments of the confined
// process.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"cloudeng.io/macos/machutils/sandbox"
)

// profileFD is the descriptor the profile is read from. It is the first free
// one after the standard three, which is what os/exec's ExtraFiles assigns.
const profileFD = 3

func main() {
	if len(os.Args) < 2 {
		fail("usage: %v /absolute/path/to/command [arguments...] with the profile on fd %v",
			filepath.Base(os.Args[0]), profileFD)
	}

	profile := os.NewFile(profileFD, "profile")
	if profile == nil {
		fail("no profile on fd %v", profileFD)
	}
	sbpl, err := io.ReadAll(profile)
	if err != nil {
		fail("reading the profile from fd %v: %v", profileFD, err)
	}
	if len(sbpl) == 0 {
		// An empty profile is not a policy that denies everything, it is a
		// profile that fails to compile, and running the command unconfined
		// because the policy did not arrive is the one outcome to avoid.
		fail("the profile on fd %v is empty", profileFD)
	}
	// The command does not inherit the descriptor: it has no use for the
	// policy it is running under, and leaving it open would hand every child
	// a readable copy of it.
	if err := profile.Close(); err != nil {
		fail("closing fd %v: %v", profileFD, err)
	}

	argv := os.Args[1:]
	if err := sandbox.Exec(string(sbpl), argv, os.Environ()); err != nil {
		fail("%v: %v", argv[0], err)
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

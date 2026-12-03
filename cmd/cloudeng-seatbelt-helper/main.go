// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Command cloudeng-seatbelt-helper runs one command under one seatbelt
// profile. It reads the profile from a file descriptor, applies it to itself,
// and then becomes the command.
//
// Usage:
//
//	cloudeng-seatbelt-helper [flags] /absolute/path/to/command [arguments...]
//
//	-profile-fd N    read the profile from this descriptor (default 3)
//	-path P          exec this program, taking the first argument as its argv[0]
//
// So the simplest invocation is:
//
//	cloudeng-seatbelt-helper /bin/echo hello   3</profile.sb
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
//
// The descriptor is a flag rather than a fixed number because a caller may
// have descriptors of its own to pass on. os/exec assigns ExtraFiles from 3
// upwards, so a fixed 3 would collide with the caller's first one and the
// profile would be read from the wrong descriptor; see
// cloudeng.io/macos/machutils/seatbelt/sbexec, which appends its pipe to
// whatever the caller already had and says which number it landed on.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"cloudeng.io/macos/machutils/seatbelt/sbexec"
)

// defaultProfileFD is the descriptor the profile is read from unless another
// is named. It is the first free one after the standard three, which is what
// os/exec's ExtraFiles assigns to the first file a caller passes.
const defaultProfileFD = 3

var (
	profileFDFlag = flag.Int("profile-fd", defaultProfileFD,
		"the descriptor the profile is read from")
	pathFlag = flag.String("path", "",
		"the program to exec, if it is not the first argument; the first argument is then the command's argv[0]")
)

func main() {
	flag.Parse()
	argv := flag.Args()
	if len(argv) == 0 {
		fail("usage: %v [-profile-fd=N] [-path=P] /absolute/path/to/command [arguments...]",
			filepath.Base(os.Args[0]))
	}
	// Without -path the command names itself, which is the form a caller
	// writing the invocation by hand would use.
	path := *pathFlag
	if path == "" {
		path = argv[0]
	}
	if !filepath.IsAbs(path) {
		// A relative path cannot be matched against a profile's rules, which
		// name resolved paths, so it is refused rather than resolved here
		// against a working directory the policy did not account for.
		fail("%v: the command must be an absolute path", path)
	}

	if *profileFDFlag < 0 {
		fail("invalid profile descriptor %v", *profileFDFlag)
	}
	profile := os.NewFile(uintptr(*profileFDFlag), "profile") //nolint:gosec // a descriptor number, not an integer conversion of untrusted data
	if profile == nil {
		fail("invalid profile descriptor %v", *profileFDFlag)
	}
	sbpl, err := io.ReadAll(profile)
	if err != nil {
		fail("reading the profile from fd %v: %v", *profileFDFlag, err)
	}
	if len(sbpl) == 0 {
		// An empty profile is not a policy that denies everything, it is a
		// profile that fails to compile, and running the command unconfined
		// because the policy did not arrive is the one outcome to avoid.
		fail("the profile on fd %v is empty", *profileFDFlag)
	}
	// The command does not inherit the descriptor: it has no use for the
	// policy it is running under, and leaving it open would hand every child
	// a readable copy of it.
	if err := profile.Close(); err != nil {
		fail("closing fd %v: %v", *profileFDFlag, err)
	}

	// Applied and exec'd here rather than through sbexec.Exec because that
	// takes the program from argv[0], and the point of -path is to let the
	// command keep the argv[0] its caller chose: os/exec sets it to the name
	// as written rather than to the resolved path.
	if err := sbexec.Apply(string(sbpl)); err != nil {
		fail("%v: %v", path, err)
	}
	fail("%v: %v", path, syscall.Exec(path, argv, os.Environ()))
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

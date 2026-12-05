// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package helper runs one command under one seatbelt profile. It reads the
// profile from a file descriptor, applies it to the calling process, and then
// becomes the command.
//
// It is the implementation of the seatbelt command's helper subcommand, which
// is how a caller reaches it:
//
//	seatbelt helper [flags] /absolute/path/to/command [arguments...]   3</profile.sb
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
//
// A caller written in Go needs none of this: sbexec does the same thing for an
// [os/exec.Cmd] by re-execing the calling program, with no second process to
// name and no descriptor to agree on. This is for everything else.
package helper

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"cloudeng.io/macos/machutils/seatbelt/sbexec"
)

// DefaultProfileFD is the descriptor the profile is read from unless another
// is named. It is the first free one after the standard three, which is what
// os/exec's ExtraFiles assigns to the first file a caller passes.
const DefaultProfileFD = 3

// Flags are the helper subcommand's flags.
type Flags struct {
	ProfileFD int    `subcmd:"profile-fd,3,the descriptor the profile is read from"`
	Path      string `subcmd:"path,,the program to exec if it is not the first argument; the first argument is then the command's argv[0]"`
}

// Run reads a profile from profileFD, applies it to this process, and execs
// argv. It returns only on failure, since on success this process is the
// command.
//
// path is the program to exec; empty means argv[0], which is the form a caller
// writing the invocation by hand would use. Naming it separately is what lets
// the command keep the argv[0] its caller chose, which os/exec sets to the
// name as written rather than to the resolved path.
func Run(profileFD int, path string, argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("usage: helper [--profile-fd=N] [--path=P] /absolute/path/to/command [arguments...]")
	}
	if path == "" {
		path = argv[0]
	}
	if !filepath.IsAbs(path) {
		// A relative path cannot be matched against a profile's rules, which
		// name resolved paths, so it is refused rather than resolved here
		// against a working directory the policy did not account for.
		return fmt.Errorf("%v: the command must be an absolute path", path)
	}
	profile, err := readProfile(profileFD)
	if err != nil {
		return err
	}
	// Applied and exec'd here rather than through sbexec.Exec because that
	// takes the program from argv[0], and the point of path is to let the
	// command keep the argv[0] its caller chose.
	if err := sbexec.Apply(profile); err != nil {
		return fmt.Errorf("%v: %w", path, err)
	}
	return fmt.Errorf("%v: %w", path, syscall.Exec(path, argv, os.Environ()))
}

// readProfile reads the whole profile from fd and closes it.
func readProfile(fd int) (string, error) {
	// Capture secured this at process start; reaching here without it means
	// Run was called without main having done so.
	file := profileFile
	if file == nil {
		return "", fmt.Errorf("the profile descriptor %v was not secured at startup", fd)
	}
	profile, err := io.ReadAll(file)
	if err != nil {
		return "", fmt.Errorf("reading the profile from fd %v: %w", fd, err)
	}
	if len(profile) == 0 {
		// An empty profile is not a policy that denies everything, it is a
		// profile that fails to compile, and running the command unconfined
		// because the policy did not arrive is the one outcome to avoid.
		return "", fmt.Errorf("the profile on fd %v is empty", fd)
	}
	// The command does not inherit the descriptor: it has no use for the
	// policy it is running under, and leaving it open would hand every child
	// a readable copy of it.
	if err := file.Close(); err != nil {
		return "", fmt.Errorf("closing fd %v: %w", fd, err)
	}
	return string(profile), nil
}

// profileFile is the descriptor the profile arrives on, secured by [Capture]
// before anything else in the process could take it. It is package state
// because it models process state: there is one descriptor table, and the
// window in which it has to be claimed is before main does anything else.
var profileFile *os.File

// Capture secures the profile descriptor, and must be called as the first
// thing main does.
//
// It exists because this is a subcommand of a larger binary rather than a
// binary of its own. The profile arrives on a descriptor agreed in advance, and
// a descriptor number only means anything while nothing else has taken it: the
// Go runtime creates internal pipes of its own - for signal delivery, which
// cmdutil/subcmd installs before it runs any subcommand - and those take the
// lowest free descriptors. If the profile descriptor is not open, the runtime
// takes its number, and a read of it then blocks forever on a pipe nothing will
// ever write to, rather than failing. The tiny standalone binary this replaced
// could not hit that, because it opened nothing before reading.
//
// So the descriptor is duplicated here, while the only thing that has run is
// main. After that the number may be reused by anything; what Run reads is the
// duplicate.
//
// args are the arguments after the program name. Capture does nothing unless
// they name the helper subcommand, and it parses only enough of them to find
// the descriptor: flag parsing proper happens later, and by then it is too
// late.
func Capture(args []string) error {
	if len(args) == 0 || args[0] != "helper" {
		return nil
	}
	fd, err := profileFDArg(args[1:])
	if err != nil {
		return err
	}
	if fd < 0 {
		return fmt.Errorf("invalid profile descriptor %v", fd)
	}
	dup, err := syscall.Dup(fd)
	if err != nil {
		// Which is what happens when nothing was passed on it at all.
		return fmt.Errorf("the profile descriptor %v is not open: %w", fd, err)
	}
	syscall.CloseOnExec(dup)
	profileFile = os.NewFile(uintptr(dup), "profile") //nolint:gosec // a descriptor number, not an integer conversion of untrusted data
	return nil
}

// profileFDArg finds the profile descriptor named in args, or
// [DefaultProfileFD] if none is. It understands the two spellings the flag
// package accepts for an int flag, with one or two leading dashes, and stops at
// the "--" that ends this subcommand's own flags, since everything after it
// belongs to the command being run.
func profileFDArg(args []string) (int, error) {
	const name = "profile-fd"
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		flag, value, hasValue := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		if flag != name || arg == flag {
			// Not this flag, or not a flag at all: the first bare argument is
			// the command, so its own flags cannot be mistaken for ours.
			if !strings.HasPrefix(arg, "-") {
				break
			}
			continue
		}
		if !hasValue {
			if i+1 >= len(args) {
				return 0, fmt.Errorf("--%v: missing value", name)
			}
			value = args[i+1]
		}
		fd, err := strconv.Atoi(value)
		if err != nil {
			return 0, fmt.Errorf("--%v: %w", name, err)
		}
		return fd, nil
	}
	return DefaultProfileFD, nil
}

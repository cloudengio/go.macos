// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package sbexec runs an [os/exec.Cmd] under a seatbelt profile.
//
//	cmd := exec.Command("/bin/sh", "-c", "echo hello")
//	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
//	err := sbexec.Run(profile, cmd)
//
// Importing the package is all a program has to do. The Cmd is still a Cmd:
// stdio, pipes, Dir and Env, exit codes, signals, process groups,
// CommandContext cancellation and ProcessState all behave as they would for an
// unconfined command, because the command ends up a direct child of the caller
// holding the caller's own descriptors.
//
// # How a command gets confined
//
// A seatbelt profile can only be applied by the process it applies to, is
// applied once, and is inherited by every descendant. So confining one command
// on its own means a fresh process that applies the profile to itself and then
// execs - and Go cannot run code between fork and exec.
//
// That fresh process is this binary, re-exec'd. [Confine] points the Cmd at
// [os.Executable], leaves the command's real path and the profile's descriptor
// in [Env], and this package's init function picks them up in the child,
// applies the profile and execs. There is nothing to call and no second binary
// to deploy.
//
// Two consequences follow from applying the profile before the exec. The
// profile has to permit exec'ing the command; when it does not, the command
// exits 126 with the reason on standard error rather than dying silently. And
// confining anything requires an unconfined caller, because a profile cannot
// be narrowed once applied - so these functions fail when called from a
// process that is already confined.
//
// # Scope
//
// This package takes a rendered profile and a command. Every low-level detail
// is here: [Apply] is the cgo call into libsandbox, [Exec] applies a profile
// and replaces the process with the command, and [Run], [Start] and [Confine]
// are the os/exec surface built on them.
//
// It does not compose profiles, decide which profile a command should get, or
// know anything about policy: see cloudeng.io/macos/machutils/seatbelt for the
// profile model.
package sbexec

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Env is the environment variable that carries a profile from the caller to
// the process that applies it: the descriptor the profile arrives on and the
// path of the command to exec, separated by a colon.
//
// [Confine] sets it on [os/exec.Cmd.Env] and nowhere else. The calling process
// never has it set, which is why this package's init function does nothing
// there; the only process that finds it set is the one Confine prepared for
// the purpose, and that process removes it before exec'ing the command, so
// neither the command nor anything the command starts inherits it.
//
// A caller that replaces Cmd.Env after calling Confine removes it, and the
// child then runs the calling program's own main under the command's
// arguments. Set Cmd.Env before confining, not after.
const Env = "CLOUDENG_SBEXEC"

// The errors Confine returns. Each of them is a refusal to start the command,
// because a command that runs less confined than its caller asked for is worse
// than one that does not run.
var (
	// ErrEmptyProfile is returned for a profile with no content. An empty
	// profile is not a policy that denies everything; it is one that fails to
	// compile.
	ErrEmptyProfile = errors.New("the profile is empty")

	// ErrNotAbsolute is returned when the command is not an absolute path.
	// A profile's rules name resolved paths, and the confined process execs
	// the command by the path it is given.
	ErrNotAbsolute = errors.New("the command must be an absolute path")

	// ErrAlreadyConfined is returned when a command has already been confined.
	// Confining twice would apply only the second profile and discard the
	// first.
	ErrAlreadyConfined = errors.New("the command has already been confined")

	// ErrAlreadyStarted is returned when a command has already been started,
	// at which point there is nothing left to confine.
	ErrAlreadyStarted = errors.New("the command has already been started")
)

// Confine rewrites cmd so that starting it runs the command under profile.
// [Run] and [Start] are two lines each on top of it; it is exported because
// what happens to the Cmd afterwards is the caller's business - Output,
// StdoutPipe, Start and Wait, or handing it to something that takes a
// *exec.Cmd.
//
// Three things about cmd change. [os/exec.Cmd.Path] becomes this executable,
// so Cmd.String and any error quoting the command name it rather than the
// command; [os/exec.Cmd.Args] is untouched, so the command still sees the
// argv, argv[0] included, that its caller chose. The profile is appended to
// [os/exec.Cmd.ExtraFiles], after whatever the caller put there, so the
// caller's own descriptors keep the numbers os/exec would have given them.
// And [Env] is added to [os/exec.Cmd.Env].
//
// The appended descriptor is the caller's to close once the command has
// started (or if Start fails), since os/exec does not close ExtraFiles. Run
// and Start do it; a caller using Confine directly should close the last
// element of cmd.ExtraFiles after Start returns so the pipe writer goroutine
// can exit even on error.
func Confine(profile string, cmd *exec.Cmd) error {
	_, err := confine(profile, cmd)
	return err
}

// confine is Confine, returning the descriptor the profile is read from so
// that Run and Start can close the parent's copy of it.
func confine(profile string, cmd *exec.Cmd) (*os.File, error) {
	if profile == "" {
		return nil, ErrEmptyProfile
	}
	if cmd.Err != nil {
		// Set by exec.Command when the command was not found. Reported as it
		// stands rather than replaced by a later error that would describe the
		// wrong problem.
		return nil, cmd.Err
	}
	if cmd.Process != nil {
		return nil, ErrAlreadyStarted
	}
	if !filepath.IsAbs(cmd.Path) {
		return nil, fmt.Errorf("%w: %q", ErrNotAbsolute, cmd.Path)
	}
	self, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("finding this executable: %w", err)
	}

	// A nil Env means os/exec uses the caller's own environment, which has to
	// be materialised here in order to add to it. Copied rather than appended
	// to in place, so that a caller's slice is not written through.
	env := cmd.Env
	if env == nil {
		env = os.Environ()
	}
	confined := make([]string, 0, len(env)+1)
	for _, e := range env {
		if strings.HasPrefix(e, Env+"=") {
			return nil, fmt.Errorf("%w: %v is already set", ErrAlreadyConfined, Env)
		}
		confined = append(confined, e)
	}

	read, write, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("creating the pipe for the profile: %w", err)
	}
	// Written in the background because nothing reads it until the child
	// exists: a profile larger than the pipe buffer would deadlock a write
	// done here. A short write leaves the child with a truncated profile,
	// which could fail to compile or drop trailing deny rules, so the child
	// only proceeds once it reads the full profile to EOF.
	go func() {
		defer write.Close()
		_, _ = write.WriteString(profile)
	}()

	profileFD := 3 + len(cmd.ExtraFiles)
	cmd.ExtraFiles = append(cmd.ExtraFiles, read)
	confined = append(confined, fmt.Sprintf("%v=%v:%v", Env, profileFD, cmd.Path))
	cmd.Env = confined
	if len(cmd.Args) == 0 {
		cmd.Args = []string{cmd.Path}
	}
	cmd.Path = self
	return read, nil
}

// Run confines cmd with profile and runs it, returning what
// [os/exec.Cmd.Run] returns. A command that could not be confined is not
// started, and that error is returned instead.
func Run(profile string, cmd *exec.Cmd) error {
	if err := Start(profile, cmd); err != nil {
		return err
	}
	return cmd.Wait()
}

// Start confines cmd with profile and starts it, returning what
// [os/exec.Cmd.Start] returns. The caller waits for it with
// [os/exec.Cmd.Wait], as for any other command.
func Start(profile string, cmd *exec.Cmd) error {
	profileFile, err := confine(profile, cmd)
	if err != nil {
		return err
	}
	// Closed once the child has it, since os/exec does not close ExtraFiles.
	defer profileFile.Close()
	return cmd.Start()
}

// init turns this process into the command when it was re-exec'd by [Confine],
// [Run] or [Start]. In every other process - which is every process this
// package did not start - it reads one environment variable and returns.
//
// It is an init function rather than something for main to call because the
// re-exec'd process is this same binary: the code that turns it into the
// command has to run in this binary, before it does its own work, and a
// program that had to call it could forget to. Other packages' init functions
// may run before this one, and in a re-exec'd process their work is wasted but
// harmless, since the process is about to be replaced.
func init() {
	if v := os.Getenv(Env); v != "" {
		become(v)
	}
}

// become applies the profile described by v and execs the command. It does not
// return.
//
// Every failure exits rather than returning an error, because there is nothing
// this process could usefully do with one: it exists only to become the
// command, and carrying on would run the calling program's own main under the
// command's arguments - both wrong and hard to diagnose. The status is 126, as
// a shell uses for a command that was found but could not be run, and the
// reason goes to standard error.
func become(v string) {
	fdText, path, ok := strings.Cut(v, ":")
	if !ok {
		fail("%v=%q is malformed, want <fd>:<path>", Env, v)
	}
	fd, err := strconv.Atoi(fdText)
	if err != nil || fd < 0 {
		fail("%v=%q does not start with a valid descriptor", Env, v)
	}

	file := os.NewFile(uintptr(fd), "seatbelt profile")
	if file == nil {
		fail("descriptor %v is not valid", fd)
	}
	profile, err := io.ReadAll(file)
	if err != nil {
		fail("reading the profile from descriptor %v: %v", fd, err)
	}
	if err := file.Close(); err != nil {
		fail("closing descriptor %v: %v", fd, err)
	}
	if len(profile) == 0 {
		fail("the profile on descriptor %v is empty", fd)
	}

	if err := Apply(string(profile)); err != nil {
		fail("%v: %v", path, err)
	}

	// Removed so that the command does not try to confine itself again, which
	// matters when the command is this binary.
	env := make([]string, 0, len(os.Environ()))
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, Env+"=") {
			env = append(env, e)
		}
	}
	// Exec does not return on success: this process is the command now. The
	// path comes from the environment by design - this process exists only to
	// become the command its parent named - and whoever set it already had
	// everything needed to run that command directly. Reaching here under a
	// profile strictly narrower than the parent's is the whole point.
	fail("%v: %v", path, syscall.Exec(path, os.Args, env)) //nolint:gosec // see above
}

// fail reports why the command could not be run and exits. 126 is what a
// shell uses for a command that was found but could not be executed.
func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "sbexec: "+format+"\n", args...)
	os.Exit(126)
}

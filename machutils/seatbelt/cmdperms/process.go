// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cmdperms

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

// FuncProcess is the name of the process capability permission function.
//
// It is specific to seatbelt rather than part of the essential vocabulary,
// because process control is described differently by every mechanism that has
// it, and no two would agree on what a capability name meant.
const FuncProcess = "process"

// KindProcess is the kind of request a process capability permission answers.
const KindProcess = "seatbelt.process"

// ProcessRequest asks whether the named process capability is permitted. The
// names are those listed by [Capabilities].
type ProcessRequest struct{ Capability string }

// Kind returns KindProcess.
func (ProcessRequest) Kind() string { return KindProcess }

// The capabilities accepted by the process permission function.
//
// None of them is needed to start a binary - the loader fragment grants none -
// so a configuration naming one is asking for something the command itself
// does.
//
// CapFork is the one that decides whether a command can run another program at
// all, so a configuration naming it is granting more than it may look like.
// Note that fork alone starts nothing: a profile also has to name the
// executable, through exec_glob or exec_regex.
//
// The set is coarser than the SBPL operations behind it, because the fragments
// are what this package can emit and they are bundles. CapRuntime covers
// sysctl-read, ipc-posix-shm-read* and self-targeted process-info* together;
// CapStdio covers reads, writes and ioctls on seven device nodes. Offering a
// name per operation would describe a granularity that nothing here can
// deliver, which is worse than naming the bundle.
//
// Signalling is not among them. It is governed by the essential signal
// function, which names the processes a command may signal rather than
// granting the operation outright. Two ways to say the same thing would differ
// the moment one of them gained a target.
const (
	// CapFork permits process-fork: creating a child process at all.
	CapFork = "fork"
	// CapRuntime permits the sysctl, shared-memory and self-introspection
	// reads that language runtimes make before main. Without it a Go command
	// dies reporting "failed to get system page size" and a Rust one "failed
	// to allocate a guard page", both before reaching their own code.
	CapRuntime = "runtime"
	// CapStdio permits the standard device nodes a command-line program
	// expects: /dev/null, /dev/zero, /dev/urandom, /dev/tty, /dev/stdout,
	// /dev/stderr and /dev/dtracehelper.
	CapStdio = "stdio"
)

// Capabilities returns the capability names the process permission function
// accepts.
func Capabilities() []string {
	return []string{CapFork, CapRuntime, CapStdio}
}

// processPermission is the compiled form of process.
type processPermission struct{ caps []string }

// Kind returns KindProcess.
func (*processPermission) Kind() string { return KindProcess }

// String renders the permission as the expression it was written as.
func (p *processPermission) String() string { return expr(FuncProcess, p.caps) }

// Match reports whether req names one of the permitted capabilities.
func (p *processPermission) Match(_ context.Context, req permissions.Request) (bool, string, error) {
	r, ok := req.(ProcessRequest)
	if !ok || !slices.Contains(p.caps, r.Capability) {
		return false, "", nil
	}
	return true, p.String(), nil
}

// Allow renders the fragments for each named capability, in the order
// [Capabilities] lists them so that two configurations granting the same set
// render identically.
func (p *processPermission) Allow() (string, error) {
	var out strings.Builder
	for _, c := range Capabilities() {
		if !slices.Contains(p.caps, c) {
			continue
		}
		var (
			rules string
			err   error
		)
		switch c {
		case CapFork:
			rules, err = sbpl.Invocations(true)
		case CapRuntime:
			rules, err = sbpl.ProcessRuntime()
		case CapStdio:
			rules, err = sbpl.Stdio()
		}
		if err != nil {
			return "", fmt.Errorf("%v: %v: %w", FuncProcess, c, err)
		}
		out.WriteString(rules)
	}
	return out.String(), nil
}

// Deny reports that a process capability cannot be withheld. Each one is
// an unfiltered operation rather than a set of named things, and SBPL has
// nothing to subtract a capability from: withholding it means not granting it.
func (p *processPermission) Deny() (string, error) {
	return "", fmt.Errorf("%w: %v", ErrCannotWithhold, p)
}

func newProcess(_ context.Context, args ...any) (*processPermission, error) {
	caps, err := stringArgs(FuncProcess, args)
	if err != nil {
		if errors.Is(err, ErrNoArguments) {
			return nil, fmt.Errorf("%w: expected one or more of %v",
				err, strings.Join(Capabilities(), " "))
		}
		return nil, err
	}
	for _, c := range caps {
		if !slices.Contains(Capabilities(), c) {
			return nil, fmt.Errorf("%v: %w: %q: expected one of %v",
				FuncProcess, ErrUnknownCapability, c, strings.Join(Capabilities(), " "))
		}
	}
	return &processPermission{caps: caps}, nil
}

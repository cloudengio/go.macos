// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin && cgo

package seatbelt

/*
#cgo LDFLAGS: -lsandbox

#include <stdint.h>
#include <stdlib.h>
#include <sys/types.h>

// These are declared here rather than taken from <sandbox.h> for two reasons:
// sandbox_init is marked deprecated there, which would warn at every call
// site even though it is the only supported way in, and sandbox_check is not
// declared there at all.
int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
void sandbox_free_error(char *errorbuf);
int sandbox_check(pid_t pid, const char *operation, int type, ...);

// SANDBOX_FILTER_NONE and SANDBOX_FILTER_PATH, the two filter types used
// here. sandbox_check is variadic, which cgo cannot call, so each form it is
// used in gets a wrapper. Calling it through a non-variadic declaration
// instead would be an ABI mismatch on arm64, where variadic arguments are
// passed on the stack rather than in registers.
static int sandboxCheckPath(pid_t pid, const char *operation, const char *path) {
	return sandbox_check(pid, operation, 1, path);
}

static int sandboxCheckNoFilter(pid_t pid, const char *operation) {
	return sandbox_check(pid, operation, 0);
}
*/
import "C"

import (
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// Apply applies profile, which must be SBPL as rendered by Profile.SBPL, to
// the running process. It takes effect immediately, is inherited by every
// child and survives exec.
//
// It can only be done once. A process that has already applied a profile
// cannot apply another, so this returns an error wrapping ErrApplyFailed on a
// second call even for a profile that would narrow the policy further. There
// is likewise no way to remove or widen a profile, and no way to ask the
// kernel whether one is in effect: a caller that needs to know has to
// remember. Check answers the related but different question of whether a
// particular operation is currently permitted.
//
// The practical consequence is that a policy per command invocation means a
// process per command invocation. See Exec.
func Apply(profile string) error {
	if strings.IndexByte(profile, 0) >= 0 {
		return fmt.Errorf("%w: profile contains a NUL byte", ErrApplyFailed)
	}
	cProfile := C.CString(profile)
	defer C.free(unsafe.Pointer(cProfile))
	var cErr *C.char
	// No flags: the only documented one, SANDBOX_NAMED, selects a profile by
	// name from the system's own rather than taking one inline.
	//nolint:gocritic // dupSubExpr: reported against cgo's generated wrapper, not this call.
	rc, errno := C.sandbox_init(cProfile, C.uint64_t(0), &cErr)
	if rc == 0 {
		if cErr != nil {
			C.sandbox_free_error(cErr)
		}
		return nil
	}
	var message string
	if cErr != nil {
		message = C.GoString(cErr)
		C.sandbox_free_error(cErr)
	}
	if message == "" {
		message = "no reason reported"
	}
	if errno != nil && errno != syscall.Errno(0) {
		return fmt.Errorf("%w: %v: %w", ErrApplyFailed, message, errno)
	}
	return fmt.Errorf("%w: %v", ErrApplyFailed, message)
}

// Exec applies profile to the running process and then replaces it with the
// command named by argv[0], which must be an absolute path. It returns only on
// failure.
//
// This is the whole of how a policy is attached to a command invocation. The
// profile has to be applied by the process that is about to become the
// command, before it becomes it, because by the time the command is running it
// is too late to confine it and because the policy cannot be changed
// afterwards. A caller that wants to run several commands under different
// policies therefore needs a fresh process for each, which is what makes this
// the entry point of a helper binary rather than something a long-lived
// process calls.
//
// The profile has to satisfy the dynamic loader of the new image as well as
// the command itself, which needs more than an already running process does.
// Baseline documents what was measured to be enough.
func Exec(profile string, argv, env []string) error {
	if len(argv) == 0 || !filepath.IsAbs(argv[0]) {
		return ErrNoCommand
	}
	if err := Apply(profile); err != nil {
		return err
	}
	return syscall.Exec(argv[0], argv, env)
}

// Check reports whether op is currently permitted for the process pid, which
// may be 0 for the running process.
//
// It is worth less than it appears and should not be the only thing a profile
// is verified with. Read operations were measured to be answered correctly
// under both a deny-default and an allow-default profile. Under a
// deny-default profile, writes and outbound connections were not:
// file-write-data, file-write-create and network-outbound are all reported as
// permitted where the kernel in fact refuses them. The same checks are
// answered correctly by a profile that allows by default and denies the
// operation explicitly, which suggests the check consults the rules rather
// than the default, but that is a guess and not the measurement.
//
// The reliable way to establish what a profile permits is to attempt the
// operation in a process confined by it and look at the errno, which is what
// this package's own tests do.
//
// path is the path op applies to, or empty for an operation that is not
// filtered by one. It is resolved before the kernel is asked, as a rule in a
// profile is, so that the answer is about the file rather than about the
// spelling: the kernel is given an unresolved path verbatim and answers
// something that reflects neither the policy nor what would happen.
//
// Two limitations are worth knowing, both measured rather than documented by
// Apple:
//
// A path that does not exist is reported as not permitted, whatever the
// policy says, so a check of somewhere a file is about to be created has to
// name a directory that is there. This is the difference between Check and
// attempting the operation, and the reason a test cannot use Check alone.
//
// process-exec cannot be checked against a path at all: the kernel rejects it
// with EINVAL, which is returned here as an error wrapping ErrCheckFailed
// rather than as a denial.
func Check(pid int, op Operation, path string) (bool, error) {
	if pid < 0 || pid > math.MaxInt32 {
		return false, fmt.Errorf("%w: invalid pid %v", ErrCheckFailed, pid)
	}
	if strings.IndexByte(string(op), 0) >= 0 {
		return false, fmt.Errorf("%w: operation %q contains a NUL byte", ErrCheckFailed, op)
	}
	if path != "" {
		resolved, err := resolve(path)
		if err != nil {
			return false, fmt.Errorf("%w: %w", ErrCheckFailed, err)
		}
		path = resolved
	}
	cOp := C.CString(string(op))
	defer C.free(unsafe.Pointer(cOp))

	var rc C.int
	var errno error
	if path == "" {
		rc, errno = C.sandboxCheckNoFilter(C.pid_t(pid), cOp)
	} else {
		cPath := C.CString(path)
		defer C.free(unsafe.Pointer(cPath))
		rc, errno = C.sandboxCheckPath(C.pid_t(pid), cOp, cPath)
	}
	switch {
	case rc == 0:
		return true, nil
	case rc > 0:
		return false, nil
	}
	return false, fmt.Errorf("%w: %v on %q: %w", ErrCheckFailed, op, path, errno)
}

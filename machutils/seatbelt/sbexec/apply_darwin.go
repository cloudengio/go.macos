// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin && cgo

package sbexec

/*
#cgo LDFLAGS: -lsandbox

#include <stdint.h>
#include <stdlib.h>

// These are declared here rather than taken from <sandbox.h> because
// sandbox_init is marked deprecated there, which would warn at every call site
// even though it is the only supported way in.
int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
void sandbox_free_error(char *errorbuf);
*/
import "C"

import (
	"fmt"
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
// remember.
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
// the command itself. Loader in cloudeng.io/macos/machutils/seatbelt/sbpl
// documents what the loader was measured to need, which is less than is
// usually assumed; what the command needs in order to do its work is a
// separate question and a larger one.
func Exec(profile string, argv, env []string) error {
	if len(argv) == 0 || !filepath.IsAbs(argv[0]) {
		return ErrNoCommand
	}
	if err := Apply(profile); err != nil {
		return err
	}
	return syscall.Exec(argv[0], argv, env)
}

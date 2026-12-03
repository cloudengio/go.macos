// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package sbexec

import "errors"

// ErrNoCommand is returned by Exec when it is given no command to run, or one
// that is not an absolute path. Seatbelt policies are written in terms of
// resolved paths, so the caller, not the environment, decides which binary
// runs.
var ErrNoCommand = errors.New("no absolute path to a command to execute")

// ErrApplyFailed is returned when the kernel refuses a profile. The most
// common reason by far is that the process has already applied one: a profile
// can only be applied once per process, and a second attempt fails with EPERM
// even if it would narrow rather than widen the policy.
var ErrApplyFailed = errors.New("failed to apply the seatbelt profile")

// ErrCgoDisabled is returned when a profile is applied in an environment where
// cgo is disabled. The sandbox is reached through libsandbox, for which no
// syscall wrapper is available.
var ErrCgoDisabled = errors.New("cgo is required to apply a seatbelt profile")

// ErrUnsupportedPlatform is returned when a profile is applied on a platform
// that has no seatbelt. Profiles can still be built and rendered anywhere,
// which is what allows them to be unit tested off a macOS host.
var ErrUnsupportedPlatform = errors.New("seatbelt profiles can only be applied on macOS")

// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package seatbelt

import "errors"

// ErrPathNotAbsolute is returned when a filesystem filter is given a relative
// path. Seatbelt matches absolute, resolved paths and has no notion of a
// working directory, so a relative path cannot be expressed at all.
var ErrPathNotAbsolute = errors.New("path is not absolute")

// ErrPathNotRepresentable is returned when a path cannot be written into a
// profile, because it contains a character that would end or escape the quoted
// string it appears in.
var ErrPathNotRepresentable = errors.New("path cannot be represented in a seatbelt profile")

// ErrInvalidMachName is returned when a Mach service name contains characters
// that are not valid in one, which for the same reason as
// ErrPathNotRepresentable cannot be written into a profile.
var ErrInvalidMachName = errors.New("invalid mach service name")

// ErrInvalidPort is returned when a TCP port falls outside 1-65535.
var ErrInvalidPort = errors.New("invalid tcp port")

// ErrUnsupportedEndpoint is returned for an outbound endpoint naming something
// a profile cannot express, which today is anything but the loopback
// interface. It is an error rather than a rule that is rendered and does not
// match, since the latter grants nothing and says nothing. See Endpoint.
var ErrUnsupportedEndpoint = errors.New("outbound endpoint cannot be expressed in a seatbelt profile")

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

// ErrCheckFailed is returned when a policy check cannot be made, as opposed to
// being made and reporting that the operation is not permitted. Checking
// process-exec against a path is one such case: the kernel rejects it with
// EINVAL.
var ErrCheckFailed = errors.New("the seatbelt policy check could not be made")

// ErrCgoDisabled is returned when a profile is applied or checked in an
// environment where cgo is disabled. The sandbox is reached through libsandbox,
// for which no syscall wrapper is available.
var ErrCgoDisabled = errors.New("cgo is required to apply or check a seatbelt profile")

// ErrUnsupportedPlatform is returned when a profile is applied or checked on a
// platform that has no seatbelt. Profiles can still be built and rendered
// anywhere, which is what allows them to be unit tested off a macOS host.
var ErrUnsupportedPlatform = errors.New("seatbelt profiles can only be applied on macOS")

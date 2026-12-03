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

// ErrEnvNotFromPolicy is returned by [Matcher.Run] for a command whose Env the
// caller has already set. The environment a command is given is part of what
// the configuration decided, so Run takes it from the decision; replacing a
// caller's Env silently would discard whatever they meant by setting it, and
// using theirs would discard half of what the configuration said.
var ErrEnvNotFromPolicy = errors.New("the command's environment comes from the policy: leave Cmd.Env unset")

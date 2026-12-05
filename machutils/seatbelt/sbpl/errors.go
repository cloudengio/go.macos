// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package sbpl

import "errors"

var (
	// ErrPathNotAbsolute is returned when a filesystem rule is given a
	// relative path.
	ErrPathNotAbsolute = errors.New("path is not absolute")

	// ErrPathNotRepresentable is returned when a path contains characters that
	// cannot be written safely inside an SBPL quoted string.
	ErrPathNotRepresentable = errors.New("path cannot be represented in an SBPL rule")

	// ErrNoPaths is returned when a filesystem fragment function is called
	// with no paths.
	ErrNoPaths = errors.New("at least one path is required")

	// ErrInvalidRegex is returned when a regex filesystem fragment function
	// receives no patterns, an empty or invalid pattern, or control characters
	// that cannot be represented in an SBPL rule.
	ErrInvalidRegex = errors.New("invalid regular expression")

	// ErrInvalidMachName is returned when a Mach global service name is empty
	// or contains characters not valid in an SBPL quoted string.
	ErrInvalidMachName = errors.New("invalid mach service name")

	// ErrInvalidPort is returned when a TCP port falls outside 1-65535.
	ErrInvalidPort = errors.New("invalid tcp port")

	// ErrUnsupportedEndpoint is returned for an outbound endpoint that is not
	// on the loopback interface or cannot be parsed as host:port.
	ErrUnsupportedEndpoint = errors.New("outbound endpoint cannot be expressed in SBPL")

	// ErrInvalidSignalTarget is returned for an unrecognized SignalTarget value.
	ErrInvalidSignalTarget = errors.New("invalid signal target")

	// ErrEmptyInvocation is returned by Invocations when neither fork nor any
	// executable path is requested.
	ErrEmptyInvocation = errors.New("invocation must permit fork or at least one executable path")

	// ErrInvalidFragment is returned by Compose and ValidateFragment when a
	// fragment contains NUL bytes, unbalanced S-expressions, unclosed literals,
	// or forbidden preamble directives such as (deny default) or (version ...).
	ErrInvalidFragment = errors.New("invalid SBPL fragment")
)

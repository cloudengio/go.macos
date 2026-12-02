// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package policy

import "errors"

var (
	// ErrCannotWithhold is returned for a permission written with the ! form
	// that a profile has no way to express as an exclusion. A profile can
	// withhold a path from what it grants, but it cannot grant every Mach
	// service except one, or every port except one: those dimensions are
	// allow-lists with nothing to subtract from.
	//
	// It is an error rather than a warning because the alternative is a
	// configuration that states a restriction and a profile that does not
	// carry it, which is the one outcome worth refusing to produce.
	ErrCannotWithhold = errors.New("permission cannot be withheld by a seatbelt profile")

	// ErrNoPaths is returned by a filesystem permission function called with
	// no arguments.
	ErrNoPaths = errors.New("at least one path is required")

	// ErrCannotEnforce is returned for an essential permission function whose
	// argument says more than a seatbelt profile can express: outbound access
	// to a host that is not the loopback interface, for instance.
	//
	// It is an error rather than a narrowing because a configuration is only
	// portable if what it names is either enforced as written or refused. A
	// rule quietly enforced as something narrower confines less than it says,
	// and one enforced as something wider grants what it did not say.
	ErrCannotEnforce = errors.New("permission cannot be enforced by a seatbelt profile")

	// ErrUnknownCapability is returned for a process capability that is not
	// one of those listed by Capabilities.
	ErrUnknownCapability = errors.New("unknown process capability")

	// ErrNotAllowed is returned by Compose for a decision that was not
	// allowed, since there is no profile for a command that is not permitted
	// to run. A caller that treats a denial as a profile would run the command
	// confined rather than not at all.
	ErrNotAllowed = errors.New("the action is not allowed")
)

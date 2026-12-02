// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package policy

import (
	"fmt"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt"
)

// Profile returns the profile described by the permissions dec grants and
// withholds, and nothing more. Permissions from other registries in the same
// configuration, such as the environment functions, are passed over.
//
// What it returns is what the configuration said, which is not usually a
// profile a command can run under: a profile denies by default and a command
// needs a good deal more than any configuration would state to get as far as
// starting. Compose is what builds the profile to apply.
//
// A decision that was not allowed has no profile and returns ErrNotAllowed,
// because a profile for a command that may not run would confine it rather
// than refuse it.
func Profile(dec permissions.Decision) (seatbelt.Profile, error) {
	if !dec.Allowed {
		return seatbelt.Profile{}, fmt.Errorf("%w: %v", ErrNotAllowed, dec.Reason)
	}
	var p seatbelt.Profile
	for _, perm := range dec.Allow {
		if c, ok := perm.(contributor); ok {
			c.grant(&p)
		}
	}
	for _, perm := range dec.Deny {
		c, ok := perm.(contributor)
		if !ok {
			continue
		}
		if err := c.withhold(&p); err != nil {
			return seatbelt.Profile{}, err
		}
	}
	return p, nil
}

// Compose returns the profile a command matched by dec should run under: base
// with what dec grants added to it, clamped by each of bounds.
//
// It is the permissions-facing spelling of [seatbelt.Composition], which is
// where the order and its reasons are documented: base is what every command
// needs, the decision is what this command needs, and a bound is what no
// command may exceed however its action matched.
//
// Withheld paths survive all of it. They accumulate rather than compose away,
// which is what makes !read_fs(...) worth writing when base reads the whole
// filesystem: a path withheld by the configuration is withheld from the
// result even though base granted it outright.
func Compose(base seatbelt.Profile, dec permissions.Decision, bounds ...seatbelt.Profile) (seatbelt.Profile, error) {
	granted, err := Profile(dec)
	if err != nil {
		return seatbelt.Profile{}, err
	}
	return seatbelt.Composition{
		Base:   base,
		Grants: []seatbelt.Profile{granted},
		Bounds: bounds,
	}.Profile()
}

// Describe returns the expressions that contributed to the profile, as they
// were written in the configuration, separated into those that granted and
// those that withheld. Permissions from other registries are not described,
// since they did not contribute.
//
// It is for the record of what a command was allowed to do, which is worth
// keeping next to the rendered profile: the profile says what the kernel was
// told, and this says which lines of configuration said so.
func Describe(dec permissions.Decision) (granted, withheld []string) {
	for _, perm := range dec.Allow {
		if c, ok := perm.(contributor); ok {
			granted = append(granted, c.String())
		}
	}
	for _, perm := range dec.Deny {
		if c, ok := perm.(contributor); ok {
			withheld = append(withheld, c.String())
		}
	}
	return granted, withheld
}

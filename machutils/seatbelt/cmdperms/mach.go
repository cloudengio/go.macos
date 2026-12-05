// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cmdperms

import (
	"context"
	"fmt"

	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

// FuncMachLookup is the name of the Mach service lookup permission function.
//
// It is specific to seatbelt rather than part of the essential vocabulary,
// because Mach is a macOS mechanism with no counterpart elsewhere. A
// configuration using it is naming the platform it needs, which is the right
// outcome: a dimension only one platform can express would be silently
// ignored everywhere else if it were essential.
const FuncMachLookup = "mach_lookup"

// KindMach is the kind of a Mach lookup permission.
const KindMach = "seatbelt.mach-lookup"

// machPermission is the compiled form of mach_lookup.
type machPermission struct{ names []string }

// Kind returns KindMach.
func (*machPermission) Kind() string { return KindMach }

// String renders the permission as the expression it was written as.
func (p *machPermission) String() string { return expr(FuncMachLookup, p.names) }

// Args validates and records the Mach service names.
func (p *machPermission) Args(args ...string) error {
	if err := requireArgs(FuncMachLookup, args); err != nil {
		return err
	}
	// Rendered once here so that a name the sbpl package will not accept is a
	// configuration error rather than a failure to render the policy later.
	if _, err := sbpl.MachLookup(args...); err != nil {
		return fmt.Errorf("%v: %w", FuncMachLookup, err)
	}
	p.names = append([]string(nil), args...)
	return nil
}

// Allow renders the lookup rule.
func (p *machPermission) Allow() (string, error) {
	return sbpl.MachLookup(p.names...)
}

// Deny reports that Mach lookups cannot be withheld. The dimension is an
// allow-list of service names with nothing to subtract from: no rule grants
// every service, so there is no "every service but this one" to write.
func (p *machPermission) Deny() (string, error) {
	return "", fmt.Errorf("%w: %v", ErrCannotWithhold, p)
}

func newMachLookup(_ context.Context, _ ...any) (*machPermission, error) {
	return &machPermission{}, nil
}

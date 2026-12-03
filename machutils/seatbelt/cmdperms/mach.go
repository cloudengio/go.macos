// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cmdperms

import (
	"context"
	"fmt"
	"slices"

	"cloudeng.io/cmdutil/permissions"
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

// KindMach is the kind of request a Mach lookup permission answers. A
// permission is only ever evaluated against a request of its own kind, so the
// kind is what keeps a rule about one dimension from answering a question
// about another.
const KindMach = "seatbelt.mach-lookup"

// MachRequest asks whether the Mach service Name may be looked up.
type MachRequest struct{ Name string }

// Kind returns KindMach.
func (MachRequest) Kind() string { return KindMach }

// machPermission is the compiled form of mach_lookup.
type machPermission struct{ names []string }

// Kind returns KindMach.
func (*machPermission) Kind() string { return KindMach }

// String renders the permission as the expression it was written as.
func (p *machPermission) String() string { return expr(FuncMachLookup, p.names) }

// Match reports whether req names one of the permitted services.
func (p *machPermission) Match(_ context.Context, req permissions.Request) (bool, string, error) {
	r, ok := req.(MachRequest)
	if !ok || !slices.Contains(p.names, r.Name) {
		return false, "", nil
	}
	return true, p.String(), nil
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

func newMachLookup(_ context.Context, args ...any) (*machPermission, error) {
	names, err := stringArgs(FuncMachLookup, args)
	if err != nil {
		return nil, err
	}
	// Rendered once here so that a name the sbpl package will not accept is a
	// configuration error rather than a failure to render the policy later.
	if _, err := sbpl.MachLookup(names...); err != nil {
		return nil, fmt.Errorf("%v: %w", FuncMachLookup, err)
	}
	return &machPermission{names: names}, nil
}

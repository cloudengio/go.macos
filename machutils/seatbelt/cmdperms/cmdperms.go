// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cmdperms

import (
	"fmt"
	"strings"

	"cloudeng.io/cmdutil/permissions"
)

// Fragment is implemented by every permission this package compiles: a
// permission that renders what it governs as SBPL rules.
//
// It is what a caller uses to turn a [permissions.Decision] into a policy, and
// the reason a permission from another registry in the same configuration is
// passed over rather than misread. Recover them from a decision with
// [permissions.AllowOf] and [permissions.DenyOf]:
//
//	for _, p := range permissions.AllowOf[Fragment](dec) {
//		rules, err := p.Allow()
//		...
//	}
//
// Allow and Deny return rules only, with no (version 1) or (deny default)
// preamble, in the form [sbpl.Compose] expects. They return an error rather
// than rendering something approximate: see [ErrCannotEnforce] and
// [ErrCannotWithhold] for the cases, each of which is a dimension SBPL cannot
// describe rather than a malfunction.
//
// Everything that can be checked without rendering - that a path is absolute
// and representable, that a capability name exists, that a network target is
// one a profile can carry - is checked when the configuration is compiled, so
// a decision that reaches Allow has already had its arguments validated.
type Fragment interface {
	permissions.Permission

	// String renders the permission as the expression it was written as, for
	// diagnostics and for the record of what a command was granted.
	fmt.Stringer

	// Allow returns the SBPL rules permitting what this permission names.
	Allow() (string, error)

	// Deny returns the SBPL rules withholding what this permission names
	// from what the rules before it granted, or an error wrapping
	// ErrCannotWithhold for a dimension that cannot be subtracted from.
	//
	// SBPL is last-match-wins, so these rules are only an exclusion if nothing
	// after them says otherwise: a caller emits every Deny after every
	// Allow.
	Deny() (string, error)
}

// expr renders a permission function call the way it is written in a
// configuration.
func expr(fn string, args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = "'" + a + "'"
	}
	return fn + "(" + strings.Join(quoted, ", ") + ")"
}

// stringArgs validates that every argument is a string and that there is at
// least one, and returns them.
func stringArgs(fn string, args []any) ([]string, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("%v: %w", fn, ErrNoArguments)
	}
	out := make([]string, len(args))
	for i, a := range args {
		s, ok := a.(string)
		if !ok {
			return nil, fmt.Errorf("%v: argument %d must be a string, got %T", fn, i+1, a)
		}
		out[i] = s
	}
	return out, nil
}

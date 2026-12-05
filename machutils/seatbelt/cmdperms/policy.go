// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cmdperms

import (
	"context"
	"fmt"
	"strings"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

// Compile compiles cfg against the registries a seatbelt policy needs:
// [Registry] first (so seatbelt handles read_regex and write_regex, and via
// them read_glob and write_glob), followed by [permissions.DefaultRegistry] for
// the action and environment functions, plus any extra a caller has of its own.
func Compile(ctx context.Context, cfg *permissions.Config, extra ...*permissions.Registry) (*permissions.Policy, error) {
	cloned, table, err := prepareConfig(cfg)
	if err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, actionTableKey{}, table)
	regs := append([]*permissions.Registry{
		Registry(), permissions.DefaultRegistry(),
	}, extra...)
	return cloned.Compile(ctx, regs...)
}

// Eval matches argv against pol and returns the SBPL the command should run
// under, together with the decision that produced it.
//
// argv must be non-empty, since there is no profile without a command binary. A
// command the configuration does not allow returns [ErrNotAllowed] with the
// decision's own reason, since there is no profile for a command that may not
// run at all.
//
// environ is what the configuration's environment filters are applied to. What
// the command should actually be given is the returned
// [permissions.Decision.Env], which is what those filters made of it: using
// anything else discards half of what the configuration said, since one file
// governs both the kernel policy and the environment.
func Eval(ctx context.Context, pol *permissions.Policy, argv, environ []string) (string, *permissions.Decision, error) {
	if len(argv) == 0 {
		return "", nil, ErrNoCommand
	}
	dec, err := pol.CheckAction(ctx, argv, environ)
	if err != nil {
		return "", nil, err
	}
	if !dec.Allowed() {
		return "", dec, fmt.Errorf("%w: %v: %v",
			ErrNotAllowed, strings.Join(argv, " "), dec.Reason())
	}
	profile, err := renderSBPL(argv[0], dec)
	if err != nil {
		return "", dec, err
	}
	return profile, dec, nil
}

// SBPL renders dec as a complete profile: the loader fragment for Argv()[0]
// first, then what each granted permission renders, then what each withheld
// one does.
//
// The order is what makes a profile safe to build out of parts. SBPL is
// last-match-wins, so an exclusion is only an exclusion if nothing after it
// says otherwise, and every grant has to precede every withholding. The
// loader comes first because it grants the least and anything after it may
// narrow what it allowed.
func SBPL(dec *permissions.Decision) (string, error) {
	if dec == nil {
		return "", ErrNoCommand
	}
	argv := dec.Argv()
	if len(argv) == 0 {
		return "", ErrNoCommand
	}
	return renderSBPL(argv[0], dec)
}

func renderSBPL(execPath string, dec *permissions.Decision) (string, error) {
	allowPerms := dec.Allow()
	denyPerms := dec.Deny()
	loader, err := sbpl.Loader(execPath)
	if err != nil {
		return "", err
	}
	var fragments []string
	for _, p := range allowPerms {
		f, ok := p.(Fragment)
		if !ok {
			return "", fmt.Errorf("%w: %T does not implement cmdperms.Fragment", ErrCannotEnforce, p)
		}
		rules, err := f.Allow()
		if err != nil {
			return "", err
		}
		fragments = append(fragments, rules)
	}
	for _, p := range denyPerms {
		f, ok := p.(Fragment)
		if !ok {
			return "", fmt.Errorf("%w: %T does not implement cmdperms.Fragment", ErrCannotEnforce, p)
		}
		rules, err := f.Deny()
		if err != nil {
			return "", err
		}
		fragments = append(fragments, rules)
	}
	return sbpl.Compose(loader, fragments...)
}

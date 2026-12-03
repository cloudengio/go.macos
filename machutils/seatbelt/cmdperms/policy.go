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
// [permissions.DefaultRegistry] for the action and environment functions and
// [Registry] for the rest, plus any extra a caller has of its own. Those two
// satisfy [permissions.VerifyEssentialFuncs], which Config.Compile requires
// before it compiles anything.
func Compile(ctx context.Context, cfg *permissions.Config, extra ...*permissions.Registry) (*permissions.Policy, error) {
	regs := append([]*permissions.Registry{
		permissions.DefaultRegistry(), Registry(),
	}, extra...)
	return cfg.Compile(ctx, regs...)
}

// Eval matches req against pol and returns the SBPL the request should run
// under, together with the decision that produced it.
//
// req must be a [permissions.ActionRequest], the only request that names a
// command line and so the only one a profile can be rendered for; anything
// else returns [ErrUnsupportedRequest]. A request the configuration does not
// allow returns [ErrNotAllowed] with the decision's own reason, since there is
// no profile for a command that may not run at all.
//
// environ is what the configuration's environment filters are applied to. What
// the command should actually be given is the returned
// [permissions.Decision.Env], which is what those filters made of it: using
// anything else discards half of what the configuration said, since one file
// governs both the kernel policy and the environment.
func Eval(ctx context.Context, pol *permissions.Policy, req permissions.Request, environ []string) (string, permissions.Decision, error) {
	action, ok := req.(permissions.ActionRequest)
	if !ok {
		return "", permissions.Decision{}, fmt.Errorf("%w: %T: want %T",
			ErrUnsupportedRequest, req, permissions.ActionRequest{})
	}
	if len(action.Argv) == 0 {
		return "", permissions.Decision{}, ErrNoCommand
	}
	dec, err := pol.CheckAction(ctx, action.Argv, environ)
	if err != nil {
		return "", permissions.Decision{}, err
	}
	if !dec.Allowed {
		return "", dec, fmt.Errorf("%w: %v: %v",
			ErrNotAllowed, strings.Join(action.Argv, " "), dec.Reason)
	}
	profile, err := SBPL(dec)
	if err != nil {
		return "", dec, err
	}
	return profile, dec, nil
}

// SBPL renders dec as a complete profile: the loader fragment for Argv[0]
// first, then what each granted permission renders, then what each withheld
// one does.
//
// The order is what makes a profile safe to build out of parts. SBPL is
// last-match-wins, so an exclusion is only an exclusion if nothing after it
// says otherwise, and every grant has to precede every withholding. The
// loader comes first because it grants the least and anything after it may
// narrow what it allowed.
func SBPL(dec permissions.Decision) (string, error) {
	if len(dec.Argv) == 0 {
		return "", ErrNoCommand
	}
	loader, err := sbpl.Loader(dec.Argv[0])
	if err != nil {
		return "", err
	}
	var fragments []string
	for _, p := range permissions.AllowOf[Fragment](dec) {
		rules, err := p.Allow()
		if err != nil {
			return "", err
		}
		fragments = append(fragments, rules)
	}
	for _, p := range permissions.DenyOf[Fragment](dec) {
		rules, err := p.Deny()
		if err != nil {
			return "", err
		}
		fragments = append(fragments, rules)
	}
	return sbpl.Compose(loader, fragments...)
}

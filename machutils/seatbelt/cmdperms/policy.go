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

// Scope restricts which allow actions in a configuration are active when
// compiling a policy. At most one of Action and ParentAction may be set.
type Scope struct {
	// Action restricts matching to allow actions with this Name.
	Action string
	// ParentAction restricts matching to child allow actions permitted by
	// this named allow action's action(...) permissions.
	ParentAction string
}

// Compile compiles cfg against the registries a seatbelt policy needs:
// [Registry] first (so seatbelt handles read_regex and write_regex, and via
// them read_glob, write_glob and the read_write shorthands), followed by [permissions.DefaultRegistry] for
// the action and environment functions, plus any extra a caller has of its own.
func Compile(ctx context.Context, cfg *permissions.Config, extra ...*permissions.Registry) (*permissions.Policy, error) {
	return CompileScoped(ctx, cfg, Scope{}, extra...)
}

// CompileScoped compiles cfg with optional [Scope] filtering applied after
// validating use(...) and action(...) references against the full config.
func CompileScoped(ctx context.Context, cfg *permissions.Config, scope Scope, extra ...*permissions.Registry) (*permissions.Policy, error) {
	if scope.Action != "" && scope.ParentAction != "" {
		return nil, fmt.Errorf("cannot specify both action %q and parent action %q", scope.Action, scope.ParentAction)
	}
	cloned, table, resolved, err := prepareConfigWithResolved(cfg)
	if err != nil {
		return nil, err
	}
	if err := filterScopedConfig(cloned, resolved, scope); err != nil {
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
	dec, err := Check(ctx, pol, argv, environ)
	if err != nil {
		return "", dec, err
	}
	profile, err := Profile(argv, dec)
	if err != nil {
		return "", dec, err
	}
	return profile, dec, nil
}

// Check matches argv against pol and returns the decision, as [Eval] does,
// without rendering a profile. It is for a caller that has to act on the
// decision before the profile can be rendered - starting a proxy for the
// network ACLs the decision carries, say - and that then calls [Profile].
//
// The returned decision is non-nil whenever pol produced one, including for a
// command that was refused: the error is [ErrNotAllowed] and the decision
// carries the reason.
func Check(ctx context.Context, pol *permissions.Policy, argv, environ []string) (*permissions.Decision, error) {
	if len(argv) == 0 {
		return nil, ErrNoCommand
	}
	dec, err := pol.CheckAction(ctx, argv, environ)
	if err != nil {
		return nil, err
	}
	if !dec.Allowed() {
		return dec, fmt.Errorf("%w: %v: %v",
			ErrNotAllowed, strings.Join(argv, " "), dec.Reason())
	}
	return dec, nil
}

// Profile renders dec as a complete profile for a command whose binary is
// argv[0]: the loader fragment first, then what each granted permission
// renders, then any extraAllowFragments, then what each withheld permission
// does.
//
// The order is what makes a profile safe to build out of parts. SBPL is
// last-match-wins, so an exclusion is only an exclusion if nothing after it
// says otherwise, and every grant has to precede every withholding. The
// loader comes first because it grants the least and anything after it may
// narrow what it allowed. extraAllowFragments sit with the grants for that
// reason, and are emitted verbatim: nothing here validates them, so a caller
// passing a hand-written fragment is responsible for what it says.
//
// Prefer this to [SBPL] when argv is already to hand. [permissions.Decision]'s
// accessors are single-use, and SBPL spends the one read of Argv that a caller
// may still need.
func Profile(argv []string, dec *permissions.Decision, extraAllowFragments ...string) (string, error) {
	if dec == nil || len(argv) == 0 {
		return "", ErrNoCommand
	}
	return renderSBPL(argv[0], dec, extraAllowFragments...)
}

// SBPL renders dec as [Profile] does, taking the command from the decision
// itself.
//
// It consumes dec.Argv, which [permissions.Decision] permits only once: a
// caller that needs the command line as well must read it before calling this,
// or call [Profile] instead.
func SBPL(dec *permissions.Decision, extraAllowFragments ...string) (string, error) {
	if dec == nil {
		return "", ErrNoCommand
	}
	return Profile(dec.Argv(), dec, extraAllowFragments...)
}

func renderSBPL(execPath string, dec *permissions.Decision, extraAllowFragments ...string) (string, error) {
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
	fragments = append(fragments, extraAllowFragments...)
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

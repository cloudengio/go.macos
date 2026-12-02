// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package policy

import (
	"context"
	"fmt"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/cmdutil/registry"
	"cloudeng.io/macos/machutils/seatbelt"
)

// SignalPermission is the compiled form of signal, the essential permission
// function governing which processes a command may signal.
//
// Every target the function accepts is expressible in a profile, which was
// measured rather than assumed, so nothing here is refused as unenforceable:
//
//	none           no rule
//	self           no rule
//	process-group  (allow signal (target pgrp))
//	others         (allow signal)
//	any            (allow signal)
//
// Two of those pairings are worth the explanation. none and self both render
// nothing because a process can always signal itself: measured under
// (deny default) with no signal rule at all, a signal to self succeeds, and
// there is no filter that withholds it. And others, which the configuration
// defines as every process except this one, renders the same unfiltered rule
// as any, which differs from it only in including this one - so the rule is
// exact rather than a widening. SBPL's own (target others) is not used: it
// compiles, and was measured to grant nothing whatsoever.
type SignalPermission struct {
	target  permissions.SignalTarget
	signals seatbelt.Signals
}

// Kind returns permissions.KindSignal.
func (*SignalPermission) Kind() string { return permissions.KindSignal }

// Target returns the target the permission was written with.
func (p *SignalPermission) Target() permissions.SignalTarget { return p.target }

// Signals returns the destinations the permission grants, as a profile
// expresses them.
func (p *SignalPermission) Signals() seatbelt.Signals { return p.signals }

// String renders the permission as the expression it was written as.
func (p *SignalPermission) String() string {
	return expr(permissions.FuncSignal, []string{p.target.String()})
}

// Match reports whether req is a signal the profile this permission
// contributes to permits.
//
// As with [NetPermission.Match] it answers for the profile rather than for the
// target as written, and the two differ in one case: a signal to the process
// itself is permitted by every profile, so it is reported as permitted even
// where the target does not name it. Answering by target would report a
// restriction no profile carries.
func (p *SignalPermission) Match(_ context.Context, req permissions.Request) (bool, string, error) {
	r, ok := req.(permissions.SignalRequest)
	if !ok {
		return false, "", nil
	}
	if r.Target == permissions.ToSelf || p.target.Matches(r) {
		return true, p.String(), nil
	}
	return false, "", nil
}

func (p *SignalPermission) grant(prof *seatbelt.Profile) {
	// Widened rather than assigned, so that two signal expressions in one
	// action compose the way two rules always do.
	prof.Signal = max(prof.Signal, p.signals)
}

// withhold reports that signals cannot be withheld. A profile has no way to
// permit signalling one class of process while withholding another from it:
// the classes overlap, and the rules are additive.
func (p *SignalPermission) withhold(*seatbelt.Profile) error {
	return fmt.Errorf("%w: %v", ErrCannotWithhold, p)
}

// newSignal compiles signal, which takes exactly one target.
func newSignal(_ context.Context, args ...any) (*SignalPermission, error) {
	raw := registry.ConvertAnyArgs[string](args...)
	if len(raw) != 1 {
		return nil, fmt.Errorf("%v takes exactly one target, got %v",
			permissions.FuncSignal, len(raw))
	}
	target, err := permissions.ParseSignalTarget(raw[0])
	if err != nil {
		return nil, fmt.Errorf("%v: %w", permissions.FuncSignal, err)
	}
	signals := seatbelt.NoSignals
	switch target {
	case permissions.SignalProcessGroup:
		signals = seatbelt.GroupSignals
	case permissions.SignalOthers, permissions.SignalAny:
		signals = seatbelt.AllSignals
	}
	return &SignalPermission{target: target, signals: signals}, nil
}

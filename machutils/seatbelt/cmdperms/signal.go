// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cmdperms

import (
	"context"
	"fmt"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

// signalPermission is the compiled form of signal, the essential permission
// function governing which processes a command may signal.
//
// Every target the function accepts is expressible, which was measured rather
// than assumed, so nothing here is refused as unenforceable:
//
//	none           no rule
//	self           (allow signal (target self))
//	process-group  (allow signal (target pgrp))
//	others         (allow signal)
//	any            (allow signal)
//
// Two of those pairings need the explanation.
//
// self renders a rule that the kernel does not need: measured under
// (deny default) with no signal rule at all, a signal to the confined process
// itself succeeds, and there is no filter that withholds it. The rule is
// emitted anyway because a profile is read by people as well as by the kernel,
// and a configuration that said self should produce something a reviewer can
// see.
//
// others, which the configuration defines as every process except this one,
// renders the same unfiltered rule as any, which differs from it only in
// including this one - and this one is permitted regardless. So the rule is
// exact rather than a widening. SBPL's own (target others) is deliberately not
// used: it compiles, and was measured to grant nothing whatsoever.
type signalPermission struct {
	target permissions.SignalTarget
	sbpl   sbpl.SignalTarget
}

// Kind returns [permissions.KindSignal].
func (*signalPermission) Kind() string { return permissions.KindSignal }

// String renders the permission as the expression it was written as.
func (p *signalPermission) String() string {
	return expr(permissions.FuncSignal, []string{p.target.String()})
}

// Args validates and records the signal target.
func (p *signalPermission) Args(args ...string) error {
	if err := requireArgs(permissions.FuncSignal, args); err != nil {
		return err
	}
	if len(args) != 1 {
		return fmt.Errorf("%v: expected exactly one target, got %v",
			permissions.FuncSignal, len(args))
	}
	target, err := permissions.ParseSignalTarget(args[0])
	if err != nil {
		return fmt.Errorf("%v: %w", permissions.FuncSignal, err)
	}
	var rendered sbpl.SignalTarget
	switch target {
	case permissions.SignalNone:
		rendered = sbpl.SignalNone
	case permissions.SignalSelf:
		rendered = sbpl.SignalSelf
	case permissions.SignalProcessGroup:
		rendered = sbpl.SignalProcessGroup
	case permissions.SignalOthers, permissions.SignalAny:
		rendered = sbpl.SignalAll
	default:
		// Unreachable while ParseSignalTarget and the constants agree; here so
		// that a target added upstream fails loudly rather than rendering as
		// SignalNone, which would grant nothing and say nothing.
		return fmt.Errorf("%v: %w: %v", permissions.FuncSignal, ErrCannotEnforce, target)
	}
	p.target = target
	p.sbpl = rendered
	return nil
}

// Allow renders the signal rule.
func (p *signalPermission) Allow() (string, error) {
	return sbpl.Signals(p.sbpl)
}

// Deny reports that signals cannot be withheld. There is no way to permit
// signalling one class of process while withholding another from it: the
// classes overlap, the rules are additive, and the one class a configuration
// would most want to withhold - the process itself - cannot be withheld at
// all.
func (p *signalPermission) Deny() (string, error) {
	return "", fmt.Errorf("%w: %v", ErrCannotWithhold, p)
}

// newSignal constructs a signalPermission.
func newSignal(_ context.Context, _ ...any) (*signalPermission, error) {
	return &signalPermission{}, nil
}

// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package policy_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt"
	"cloudeng.io/macos/machutils/seatbelt/policy"
)

// compileSignal compiles a configuration whose single action grants the given
// signal expressions, and returns the profile it produces.
func compileSignal(t *testing.T, exprs ...string) seatbelt.Profile {
	t.Helper()
	t.Cleanup(func() {})
	spec := "actions:\n  allow:\n    - match: '^build\\b'\n      permissions:\n"
	for _, e := range exprs {
		spec += "        - " + e + "\n"
	}
	ctx := context.Background()
	cfg, err := permissions.ParseYAML([]byte(spec))
	if err != nil {
		t.Fatalf("parsing %q: %v", spec, err)
	}
	pol, err := cfg.Compile(ctx, permissions.DefaultRegistry(), policy.Registry())
	if err != nil {
		t.Fatalf("compiling %q: %v", spec, err)
	}
	dec, err := pol.CheckAction(ctx, []string{"build"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	prof, err := policy.Profile(dec)
	if err != nil {
		t.Fatal(err)
	}
	return prof
}

// TestSignalTargets records the mapping from each target a configuration can
// name to what a profile expresses, which was measured rather than assumed.
//
// none and self both produce no rule because a process can always signal
// itself; others produces the same unfiltered rule as any because the two
// differ only in whether they include this process, which is permitted
// regardless. So every target is expressible and none has to be refused.
func TestSignalTargets(t *testing.T) {
	for _, tc := range []struct {
		target string
		want   seatbelt.Signals
	}{
		{"none", seatbelt.NoSignals},
		{"self", seatbelt.NoSignals},
		{"process-group", seatbelt.GroupSignals},
		{"others", seatbelt.AllSignals},
		{"any", seatbelt.AllSignals},
	} {
		prof := compileSignal(t, "signal('"+tc.target+"')")
		if prof.Signal != tc.want {
			t.Errorf("signal(%q): got %v, want %v", tc.target, prof.Signal, tc.want)
		}
	}
}

// TestSignalRendering verifies the SBPL each value renders, since the rule for
// a process group is not of the same shape as the others.
func TestSignalRendering(t *testing.T) {
	for _, tc := range []struct {
		target string
		want   string
	}{
		{"none", ""},
		{"self", ""},
		{"process-group", "(allow signal (target pgrp))"},
		{"any", "(allow signal)"},
	} {
		sbpl, err := compileSignal(t, "signal('"+tc.target+"')").SBPL()
		if err != nil {
			t.Fatal(err)
		}
		var rules []string
		for _, line := range strings.Split(sbpl, "\n") {
			if strings.Contains(line, "signal") {
				rules = append(rules, line)
			}
		}
		got := strings.Join(rules, "\n")
		if got != tc.want {
			t.Errorf("signal(%q): got %q, want %q", tc.target, got, tc.want)
		}
	}
}

// TestSignalAccumulates verifies that two signal expressions in one action
// compose the way two rules always do, taking the more permissive, rather than
// the last one written winning.
func TestSignalAccumulates(t *testing.T) {
	for _, exprs := range [][]string{
		{"signal('self')", "signal('process-group')"},
		{"signal('process-group')", "signal('self')"},
	} {
		prof := compileSignal(t, exprs...)
		if got, want := prof.Signal, seatbelt.GroupSignals; got != want {
			t.Errorf("%v: got %v, want %v", exprs, got, want)
		}
	}
}

// TestSignalBoundClamps verifies that a bound can only narrow what an action
// was granted, which is what makes Signals a chain rather than a set.
func TestSignalBoundClamps(t *testing.T) {
	granted := compileSignal(t, "signal('any')")
	bound := seatbelt.Profile{Signal: seatbelt.GroupSignals}
	composed, err := seatbelt.Composition{
		Grants: []seatbelt.Profile{granted},
		Bounds: []seatbelt.Profile{bound},
	}.Profile()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := composed.Signal, seatbelt.GroupSignals; got != want {
		t.Errorf("clamped: got %v, want %v", got, want)
	}
	// And a bound cannot widen one.
	composed, err = seatbelt.Composition{
		Grants: []seatbelt.Profile{compileSignal(t, "signal('process-group')")},
		Bounds: []seatbelt.Profile{{Signal: seatbelt.AllSignals}},
	}.Profile()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := composed.Signal, seatbelt.GroupSignals; got != want {
		t.Errorf("a bound widened a grant: got %v, want %v", got, want)
	}
}

// TestSignalMatch verifies what the compiled permission answers, including the
// one case where it answers for the profile rather than for the target as
// written: a signal to this process is permitted by every profile.
func TestSignalMatch(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		target                      string
		self, groupMember, outsider bool
	}{
		{"none", true, false, false},
		{"self", true, false, false},
		{"process-group", true, true, false},
		{"others", true, true, true},
		{"any", true, true, true},
	} {
		factory := policy.Registry().Get(permissions.FuncSignal)
		if factory == nil {
			t.Fatalf("%v is not registered", permissions.FuncSignal)
		}
		matcher, err := factory(ctx, tc.target)
		if err != nil {
			t.Fatalf("signal(%q): %v", tc.target, err)
		}
		for _, req := range []struct {
			relationship string
			want         bool
		}{
			{permissions.ToSelf, tc.self},
			{permissions.ToGroupMember, tc.groupMember},
			{permissions.ToOutsider, tc.outsider},
		} {
			got, _, err := matcher.Match(ctx, permissions.SignalRequest{Target: req.relationship})
			if err != nil {
				t.Fatal(err)
			}
			if got != req.want {
				t.Errorf("signal(%q) against %v: got %v, want %v",
					tc.target, req.relationship, got, req.want)
			}
		}
	}
}

// TestSignalRejected covers the configurations that are refused rather than
// accepted and partly enforced: a target the function does not define, no
// target at all, more than one, and an attempt to withhold signals, which a
// profile cannot express.
func TestSignalRejected(t *testing.T) {
	ctx := context.Background()
	factory := policy.Registry().Get(permissions.FuncSignal)
	if factory == nil {
		t.Fatalf("%v is not registered", permissions.FuncSignal)
	}
	for _, tc := range []struct {
		name string
		args []any
		want error
	}{
		{"unknown target", []any{"children"}, permissions.ErrInvalidSignalTarget},
		{"no target", nil, nil},
		{"two targets", []any{"self", "others"}, nil},
		{"non-string target", []any{123}, nil},
	} {
		_, err := factory(ctx, tc.args...)
		if err == nil {
			t.Errorf("%v: got no error, want one", tc.name)
			continue
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%v: got %v, want %v", tc.name, err, tc.want)
		}
	}

	// Withholding is refused when the decision is turned into a profile,
	// rather than accepted and silently ignored.
	spec := `
actions:
  allow:
    - match: '^build\b'
      permissions:
        - '!signal("any")'
`
	cfg, err := permissions.ParseYAML([]byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := cfg.Compile(ctx, permissions.DefaultRegistry(), policy.Registry())
	if err != nil {
		t.Fatal(err)
	}
	dec, err := pol.CheckAction(ctx, []string{"build"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Profile(dec); !errors.Is(err, policy.ErrCannotWithhold) {
		t.Errorf("withholding signals: got %v, want %v", err, policy.ErrCannotWithhold)
	}
}

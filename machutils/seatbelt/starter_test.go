// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package seatbelt_test

import (
	"errors"
	"os/exec"
	"strings"
	"testing"

	"cloudeng.io/cmdutil/cmdrunner"
	"cloudeng.io/macos/machutils/seatbelt/cmdperms"
)

func TestMatcherCheck(t *testing.T) {
	m := compileMatcher(t, matcherSpec)
	if ok, reason := m.Check(t.Context(), []string{"/bin/cat", "/private/tmp/notes/a"}, nil); !ok {
		t.Errorf("not allowed: %v", reason)
	}
	ok, reason := m.Check(t.Context(), []string{"/bin/sh", "-c", "id"}, nil)
	if ok || !strings.Contains(reason, "no-shell") {
		t.Errorf("got %v, %q", ok, reason)
	}
}

func TestStarterDenied(t *testing.T) {
	m := compileMatcher(t, matcherSpec)
	cmd := exec.Command("/bin/sh", "-c", "id")
	finish, err := m.Starter().Start(t.Context(), cmd)
	if finish != nil || !errors.Is(err, cmdrunner.ErrDenied) || !errors.Is(err, cmdperms.ErrNotAllowed) {
		t.Errorf("got %v, %v", finish != nil, err)
	}
}

func TestDryRunWithMatcher(t *testing.T) {
	m := compileMatcher(t, matcherSpec)
	dry := cmdrunner.NewDryRunExecutor(nil, cmdrunner.WithChecker(m))
	if _, err := dry.Exec(t.Context(), cmdrunner.Spec{Name: "/bin/cat", Args: []string{"/private/tmp/notes/a"}}); err != nil {
		t.Error(err)
	}
	if _, err := dry.Exec(t.Context(), cmdrunner.Spec{Name: "/bin/sh"}); !errors.Is(err, cmdrunner.ErrDenied) {
		t.Errorf("got %v", err)
	}
}

// The rules name programs by path; a bare name must not get around them.
func TestResolvedProgram(t *testing.T) {
	m := compileMatcher(t, matcherSpec)
	if ok, _ := m.Check(t.Context(), []string{"sh", "-c", "id"}, nil); ok {
		t.Error("Check allowed a bare name for a denied program")
	}
	if ok, _ := m.Check(t.Context(), []string{"cat", "/private/tmp/notes/a"}, nil); !ok {
		t.Error("Check refused a bare name for an allowed program")
	}
	if ok, reason := m.Check(t.Context(), []string{"no-such-program-xyz"}, nil); ok {
		t.Errorf("an unresolvable command was allowed (%v)", reason)
	}
	_, err := m.Starter().Start(t.Context(), exec.Command("sh", "-c", "id"))
	if !errors.Is(err, cmdrunner.ErrDenied) {
		t.Errorf("Start allowed a bare name for a denied program: %v", err)
	}
}

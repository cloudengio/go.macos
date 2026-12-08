// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cmdperms_test

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt/cmdperms"
)

const scopedTestSpec = `
allow:
  - name: parent
    match: '^/bin/sh\b'
    permissions:
      - read_glob('/tmp/**')
      - action('echo-only')
  - name: echo-only
    match: '^/bin/echo\b'
    permissions:
      - read_glob('/tmp/**')
  - name: other
    match: '^/bin/ls\b'
    permissions:
      - read_glob('/tmp/**')
`

func TestCompileScopedErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg, err := permissions.ParseYAML([]byte(scopedTestSpec))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cmdperms.CompileScoped(ctx, cfg, cmdperms.Scope{Action: "echo-only", ParentAction: "parent"}); err == nil {
		t.Fatal("expected error when both Action and ParentAction are set")
	}
	if _, err := cmdperms.CompileScoped(ctx, cfg, cmdperms.Scope{Action: "missing"}); err == nil {
		t.Fatal("expected error for unknown Action")
	}
}

func TestCompileScopedAction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg, err := permissions.ParseYAML([]byte(scopedTestSpec))
	if err != nil {
		t.Fatal(err)
	}
	polAction, err := cmdperms.CompileScoped(ctx, cfg, cmdperms.Scope{Action: "echo-only"})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := polAction.CheckAction(ctx, []string{"/bin/echo", "hi"}, os.Environ())
	if err != nil || !dec.Allowed() || dec.Action() != "echo-only" {
		t.Fatalf("got allowed=%v action=%q err=%v", dec.Allowed(), dec.Action(), err)
	}
	decOther, err := polAction.CheckAction(ctx, []string{"/bin/ls"}, os.Environ())
	if err != nil || decOther.Allowed() {
		t.Fatalf("expected /bin/ls to be denied under action=echo-only, got allowed=%v err=%v", decOther.Allowed(), err)
	}
}

func TestCompileScopedParentAction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg, err := permissions.ParseYAML([]byte(scopedTestSpec))
	if err != nil {
		t.Fatal(err)
	}
	polParent, err := cmdperms.CompileScoped(ctx, cfg, cmdperms.Scope{ParentAction: "parent"})
	if err != nil {
		t.Fatal(err)
	}
	decChild, err := polParent.CheckAction(ctx, []string{"/bin/echo", "hi"}, os.Environ())
	if err != nil || !decChild.Allowed() || decChild.Action() != "echo-only" {
		t.Fatalf("got allowed=%v action=%q err=%v", decChild.Allowed(), decChild.Action(), err)
	}
	for _, cmd := range [][]string{{"/bin/ls"}, {"/bin/sh", "-c", "echo hi"}} {
		d, err := polParent.CheckAction(ctx, cmd, os.Environ())
		if err != nil || d.Allowed() {
			t.Fatalf("expected %v to be denied under parent-action=parent, got allowed=%v err=%v", cmd, d.Allowed(), err)
		}
	}
}

func TestSBPLWithExtraAllowFragments(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const spec = `
allow:
  - name: echo
    match: '^/bin/echo\b'
    permissions:
      - read_glob('/tmp/**')
      - "!read_glob('/tmp/secret/**')"
`
	cfg, err := permissions.ParseYAML([]byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := cmdperms.Compile(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := pol.CheckAction(ctx, []string{"/bin/echo", "hi"}, os.Environ())
	if err != nil || !dec.Allowed() {
		t.Fatalf("got allowed=%v err=%v", dec.Allowed(), err)
	}
	profile, err := cmdperms.SBPL(dec, `(allow network-outbound (remote tcp "localhost:12345"))`)
	if err != nil {
		t.Fatal(err)
	}
	netIdx := strings.Index(profile, `(allow network-outbound (remote tcp "localhost:12345"))`)
	denyIdx := strings.Index(profile, `(deny file-read*`)
	if netIdx < 0 || denyIdx < 0 || netIdx > denyIdx {
		t.Fatalf("expected extra allow fragment before deny rules in:\n%s", profile)
	}
}

// TestCheckAndProfileLeaveArgvAlone is the regression test for the accessor
// that made cmd/seatbelt's run subcommand panic on every invocation:
// permissions.Decision.Argv may be read once, and SBPL spends that read, so a
// caller that renders a profile and then wants the command line gets nil.
// Check and Profile exist so that a caller does not have to choose.
func TestCheckAndProfileLeaveArgvAlone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const spec = `
allow:
  - name: echo
    match: '^/bin/echo\b'
    permissions:
      - read_glob('/tmp/**')
`
	cfg, err := permissions.ParseYAML([]byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := cmdperms.Compile(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	argv := []string{"/bin/echo", "hi"}

	dec, err := cmdperms.Check(ctx, pol, argv, os.Environ())
	if err != nil {
		t.Fatal(err)
	}
	if !dec.Allowed() || dec.Action() != "echo" {
		t.Fatalf("got allowed=%v action=%q", dec.Allowed(), dec.Action())
	}
	// Rendering does not consume the command line, so the decision's own copy
	// is still there afterwards.
	if _, err := cmdperms.Profile(argv, dec); err != nil {
		t.Fatal(err)
	}
	if got := dec.Argv(); !slices.Equal(got, argv) {
		t.Errorf("got Argv %q after Profile, want %q", got, argv)
	}

	// SBPL does consume it, which is why Profile is the form to prefer. Stated
	// as a test so the contract is not only in a comment.
	dec2, err := cmdperms.Check(ctx, pol, argv, os.Environ())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cmdperms.SBPL(dec2); err != nil {
		t.Fatal(err)
	}
	if got := dec2.Argv(); got != nil {
		t.Errorf("got Argv %q after SBPL, want nil: the read should already be spent", got)
	}
}

// TestCheckRefusals covers what Check reports for a command it will not allow,
// including that the decision comes back so a caller can log the reason.
func TestCheckRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg, err := permissions.ParseYAML([]byte(scopedTestSpec))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := cmdperms.Compile(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cmdperms.Check(ctx, pol, nil, os.Environ()); !errors.Is(err, cmdperms.ErrNoCommand) {
		t.Errorf("empty argv: got %v, want ErrNoCommand", err)
	}
	dec, err := cmdperms.Check(ctx, pol, []string{"/bin/true"}, os.Environ())
	if !errors.Is(err, cmdperms.ErrNotAllowed) {
		t.Errorf("unmatched command: got %v, want ErrNotAllowed", err)
	}
	if dec == nil {
		t.Error("a refused command returned no decision: the reason is not recoverable")
	}
	// Profile refuses what it cannot render rather than producing a profile
	// with no command in it.
	if _, err := cmdperms.Profile(nil, dec); !errors.Is(err, cmdperms.ErrNoCommand) {
		t.Errorf("Profile with no argv: got %v, want ErrNoCommand", err)
	}
	if _, err := cmdperms.Profile([]string{"/bin/echo"}, nil); !errors.Is(err, cmdperms.ErrNoCommand) {
		t.Errorf("Profile with no decision: got %v, want ErrNoCommand", err)
	}
}
